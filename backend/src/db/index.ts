import crypto from 'crypto';
import pg from 'pg';
import { drizzle } from 'drizzle-orm/node-postgres';
import { eq, and, desc, sql, count, lt, gt, inArray, or, ne } from 'drizzle-orm';
import { S3Client, PutObjectCommand, GetObjectCommand, DeleteObjectCommand } from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';
import * as schema from './schema.js';
import { log } from '../utils/logger.js';
import {
  user, session, account, clients, clientData, clientFiles, logs,
  buildRecords, loginAttempts, commands, jwtSecret,
} from './schema.js';
import { resolvePermissions } from '../types/index.js';
import type { Permission, UserRole } from '../types/index.js';

const { Pool } = pg;

export type DB = ReturnType<typeof drizzle<typeof schema>>;
let poolInstance: pg.Pool | null = null;
let dbInstance: DB | null = null;
let logPruneCounter = 0;
let deviceSecretsCache: Map<string, string> | null = null;
let r2Client: S3Client | null = null;

function getR2Endpoint(): string {
  if (process.env.R2_ENDPOINT) return process.env.R2_ENDPOINT.replace(/\/$/, '');
  if (process.env.R2_ACCOUNT_ID) return `https://${process.env.R2_ACCOUNT_ID}.r2.cloudflarestorage.com`;
  throw new Error('R2_ENDPOINT or R2_ACCOUNT_ID is required for R2 storage');
}

export function getR2Client(): S3Client {
  if (!r2Client) {
    r2Client = new S3Client({
      region: 'auto',
      endpoint: getR2Endpoint(),
      credentials: {
        accessKeyId: process.env.R2_ACCESS_KEY_ID!,
        secretAccessKey: process.env.R2_SECRET_ACCESS_KEY!,
      },
    });
  }
  return r2Client;
}

export function getDb(): DB {
  if (!dbInstance) throw new Error('Database not initialized. Call initDb() first.');
  return dbInstance;
}

export async function initDb(): Promise<DB> {
  if (dbInstance) return dbInstance;
  const connectionString = process.env.DATABASE_URL;
  if (!connectionString) {
    throw new Error('DATABASE_URL is required for Neon PostgreSQL');
  }
  poolInstance = new Pool({
    connectionString,
    ssl: { rejectUnauthorized: false },
    max: 10,
  });
  dbInstance = drizzle(poolInstance, { schema });
  await poolInstance.query('SELECT 1');
  return dbInstance;
}

export async function closeDb(): Promise<void> {
  dbInstance = null;
  if (poolInstance) {
    await poolInstance.end();
    poolInstance = null;
  }
}

export async function uploadToR2(key: string, body: Buffer | Uint8Array, contentType: string): Promise<void> {
  await getR2Client().send(new PutObjectCommand({
    Bucket: process.env.R2_BUCKET_NAME!,
    Key: key,
    Body: body,
    ContentType: contentType,
  }));
}

export async function getFromR2(key: string): Promise<Buffer> {
  const res = await getR2Client().send(new GetObjectCommand({
    Bucket: process.env.R2_BUCKET_NAME!,
    Key: key,
  }));
  if (!res.Body) throw new Error(`Empty R2 object for key: ${key}`);
  const bytes = await res.Body.transformToByteArray();
  return Buffer.from(bytes);
}

export async function getR2SignedUrl(key: string, expiresIn = 3600): Promise<string> {
  return getSignedUrl(getR2Client(), new GetObjectCommand({
    Bucket: process.env.R2_BUCKET_NAME!,
    Key: key,
  }), { expiresIn });
}

export async function deleteFromR2(key: string): Promise<void> {
  await getR2Client().send(new DeleteObjectCommand({
    Bucket: process.env.R2_BUCKET_NAME!,
    Key: key,
  }));
}

export const dbHelpers = {
  async getOrCreateClientData(clientId: string, dataType: string): Promise<string> {
    const d = getDb();
    const rows = await d.select({ data: clientData.data })
      .from(clientData)
      .where(and(eq(clientData.clientId, clientId), eq(clientData.dataType, dataType)))
      .limit(1);
    if (rows[0]) return rows[0].data ?? '[]';
    await d.insert(clientData).values({ clientId, dataType, data: '[]' }).onConflictDoNothing();
    const retry = await d.select({ data: clientData.data })
      .from(clientData)
      .where(and(eq(clientData.clientId, clientId), eq(clientData.dataType, dataType)))
      .limit(1);
    return retry[0]?.data ?? '[]';
  },

  async setClientData(clientId: string, dataType: string, data: string): Promise<void> {
    await getDb().insert(clientData).values({ clientId, dataType, data })
      .onConflictDoUpdate({
        target: [clientData.clientId, clientData.dataType],
        set: { data, updatedAt: new Date().toISOString() },
      });
  },

  async addClientFile(clientId: string, fileType: string, originalName: string, mimeType: string, data: Buffer, fileSize: number): Promise<void> {
    const safeName = originalName.replace(/[^a-zA-Z0-9._-]/g, '_');
    const r2Key = `clients/${clientId}/${fileType}/${Date.now()}-${safeName}`;
    await uploadToR2(r2Key, data, mimeType || 'application/octet-stream');
    await getDb().insert(clientFiles).values({
      clientId, fileType, originalName, mimeType, r2Key, fileSize,
    });
  },

  async getClientFiles(clientId: string, fileType: string): Promise<Array<{
    id: number; originalName: string; mimeType: string | null; fileSize: number | null; createdAt: string | null; fileType: string; r2Key: string;
  }>> {
    return getDb().select({
      id: clientFiles.id,
      originalName: clientFiles.originalName,
      mimeType: clientFiles.mimeType,
      fileSize: clientFiles.fileSize,
      createdAt: clientFiles.createdAt,
      fileType: clientFiles.fileType,
      r2Key: clientFiles.r2Key,
    })
      .from(clientFiles)
      .where(and(eq(clientFiles.clientId, clientId), eq(clientFiles.fileType, fileType)))
      .orderBy(desc(clientFiles.createdAt));
  },

  async addLog(type: string, category: string, message: string, details?: string): Promise<void> {
    const d = getDb();
    await d.insert(logs).values({ type, category, message, details: details || null });
    logPruneCounter++;
    if (logPruneCounter >= 100) {
      logPruneCounter = 0;
      const cutoffRow = await d.select({ createdAt: logs.createdAt })
        .from(logs).orderBy(desc(logs.createdAt)).limit(1).offset(9999);
      if (cutoffRow.length > 0 && cutoffRow[0].createdAt) {
        await d.delete(logs).where(lt(logs.createdAt, cutoffRow[0].createdAt));
      }
    }
  },

  async cleanExpiredSessions(): Promise<number> {
    const res = await getDb().delete(session).where(lt(session.expiresAt, new Date())).returning({ id: session.id });
    return res.length;
  },

  async checkLoginAttempts(ip: string, maxAttempts: number, windowMs: number, identifier?: string): Promise<boolean> {
    const cutoff = new Date(Date.now() - windowMs).toISOString();
    const rows = await getDb().select({ count: count() })
      .from(loginAttempts)
      .where(and(eq(loginAttempts.identifier, identifier || ip), gt(loginAttempts.attemptedAt, cutoff)));
    return (rows[0]?.count ?? 0) >= maxAttempts;
  },

  async recordLoginAttempt(ip: string, identifier?: string): Promise<void> {
    await getDb().insert(loginAttempts).values({ ip, identifier: identifier || ip });
  },

  async cleanLoginAttempts(olderThanMs: number): Promise<number> {
    const cutoff = new Date(Date.now() - olderThanMs).toISOString();
    const res = await getDb().delete(loginAttempts).where(lt(loginAttempts.attemptedAt, cutoff)).returning({ id: loginAttempts.id });
    return res.length;
  },

  async getOrCreateJwtSecret(): Promise<string> {
    if (process.env.BETTER_AUTH_SECRET) return process.env.BETTER_AUTH_SECRET;
    try {
      const d = getDb();
      const rows = await d.select({ secret: jwtSecret.secret }).from(jwtSecret).where(eq(jwtSecret.id, 1)).limit(1);
      if (rows[0]?.secret && rows[0].secret.length >= 32) return rows[0].secret;
      const secret = crypto.randomBytes(48).toString('base64url');
      await d.insert(jwtSecret).values({ id: 1, secret })
        .onConflictDoUpdate({ target: jwtSecret.id, set: { secret } });
      return secret;
    } catch {
      log.error('No auth secret in DB, using ephemeral');
      return crypto.randomBytes(48).toString('base64url');
    }
  },

  async getUserByUsernameOrEmail(identifier: string): Promise<typeof schema.user.$inferSelect | undefined> {
    const lowerIdent = identifier.toLowerCase();
    const rows = await getDb().select().from(user).where(
      or(eq(sql`LOWER(${user.username})`, lowerIdent), eq(sql`LOWER(${user.email})`, lowerIdent))
    ).limit(1);
    return rows[0];
  },

  async getUserById(id: string): Promise<typeof schema.user.$inferSelect | undefined> {
    const rows = await getDb().select().from(user).where(eq(user.id, id)).limit(1);
    return rows[0];
  },

  async getAllUsers(): Promise<Array<typeof schema.user.$inferSelect>> {
    return getDb().select().from(user).orderBy(desc(user.createdAt));
  },

  async updateUser(id: string, data: Partial<typeof schema.user.$inferInsert>): Promise<boolean> {
    const res = await getDb().update(user).set({ ...data, updatedAt: new Date() }).where(eq(user.id, id)).returning({ id: user.id });
    return res.length > 0;
  },

  async updateUserPassword(userId: string, passwordHash: string): Promise<boolean> {
    const res = await getDb().update(account).set({ password: passwordHash, updatedAt: new Date() })
      .where(and(eq(account.userId, userId), eq(account.providerId, 'credential'))).returning({ id: account.id });
    return res.length > 0;
  },

  async deleteUser(id: string): Promise<string[]> {
    const d = getDb();
    const affectedDevices = await d.select({ id: clients.id }).from(clients).where(eq(clients.ownerId, id));
    await d.update(clients).set({ ownerId: null }).where(eq(clients.ownerId, id));
    await d.delete(buildRecords).where(eq(buildRecords.userId, id));
    await d.delete(user).where(eq(user.id, id));
    deviceSecretsCache = null;
    return affectedDevices.map(dev => dev.id);
  },

  async getAdminCount(): Promise<number> {
    const rows = await getDb().select({ count: count() }).from(user).where(eq(user.role, 'admin'));
    return rows[0]?.count ?? 0;
  },

  async getUserPermissions(id: string): Promise<Permission[]> {
    const rows = await getDb().select({ role: user.role, permissions: user.permissions }).from(user).where(eq(user.id, id)).limit(1);
    if (!rows[0]) return [];
    return resolvePermissions(rows[0].role as UserRole, rows[0].permissions);
  },

  async getUserSessions(userId: string): Promise<Array<typeof schema.session.$inferSelect>> {
    return getDb().select().from(session)
      .where(and(eq(session.userId, userId), gt(session.expiresAt, new Date())))
      .orderBy(desc(session.createdAt));
  },

  async getSessionByToken(token: string): Promise<typeof schema.session.$inferSelect | null> {
    const d = getDb();
    const rows = await d.select().from(session).where(eq(session.token, token)).limit(1);
    const row = rows[0];
    if (!row) return null;
    const expiresAt = row.expiresAt instanceof Date ? row.expiresAt : new Date(row.expiresAt as any);
    if (expiresAt < new Date()) {
      await d.delete(session).where(eq(session.id, row.id));
      return null;
    }
    return row;
  },

  async deleteSessionById(sessionId: string): Promise<boolean> {
    const res = await getDb().delete(session).where(eq(session.id, sessionId)).returning({ id: session.id });
    return res.length > 0;
  },

  async deleteOtherSessions(userId: string, keepToken: string): Promise<number> {
    const res = await getDb().delete(session)
      .where(and(eq(session.userId, userId), ne(session.token, keepToken))).returning({ id: session.id });
    return res.length;
  },

  async createCommand(id: string, clientId: string, cmdType: string, params: string): Promise<void> {
    await getDb().insert(commands).values({ id, clientId, cmdType, params, status: 'sent' });
  },

  async updateCommandStatus(id: string, status: 'delivered' | 'responded' | 'failed', summary?: string): Promise<void> {
    const updates: Record<string, unknown> = { status };
    if (status === 'delivered') updates.deliveredAt = new Date().toISOString();
    if (status === 'responded') {
      updates.respondedAt = new Date().toISOString();
      if (summary) updates.responseSummary = summary;
    }
    await getDb().update(commands).set(updates).where(eq(commands.id, id));
  },

  async getPendingCommandForClient(clientId: string, cmdType: string): Promise<{ id: string; status: string } | undefined> {
    const rows = await getDb().select({ id: commands.id, status: commands.status })
      .from(commands)
      .where(and(eq(commands.clientId, clientId), eq(commands.cmdType, cmdType), inArray(commands.status, ['sent', 'delivered'])))
      .orderBy(desc(commands.sentAt)).limit(1);
    return rows[0];
  },

  async markAllPendingCommandsResponded(clientId: string, cmdType: string, summary?: string): Promise<string[]> {
    const d = getDb();
    const pending = await d.select({ id: commands.id })
      .from(commands)
      .where(and(eq(commands.clientId, clientId), eq(commands.cmdType, cmdType), inArray(commands.status, ['sent', 'delivered'])));
    if (pending.length === 0) return [];
    const ids = pending.map(p => p.id);
    const nowIso = new Date().toISOString();
    await d.update(commands).set({ status: 'responded', respondedAt: nowIso, responseSummary: summary ?? null })
      .where(and(eq(commands.clientId, clientId), eq(commands.cmdType, cmdType), inArray(commands.id, ids)));
    return ids;
  },

  async markCommandResponded(commandId: string, summary?: string): Promise<boolean> {
    const res = await getDb().update(commands).set({
      status: 'responded', respondedAt: new Date().toISOString(), responseSummary: summary ?? null,
    }).where(eq(commands.id, commandId)).returning({ id: commands.id });
    return res.length > 0;
  },

  async cleanOldCommands(maxAgeMs: number = 24 * 60 * 60 * 1000): Promise<number> {
    const cutoff = new Date(Date.now() - maxAgeMs).toISOString();
    const res = await getDb().delete(commands).where(lt(commands.sentAt, cutoff)).returning({ id: commands.id });
    return res.length;
  },

  async assignDevice(clientId: string, ownerId: string): Promise<boolean> {
    const res = await getDb().update(clients).set({ ownerId }).where(eq(clients.id, clientId)).returning({ id: clients.id });
    return res.length > 0;
  },

  async unassignDevice(clientId: string): Promise<boolean> {
    const res = await getDb().update(clients).set({ ownerId: null }).where(eq(clients.id, clientId)).returning({ id: clients.id });
    return res.length > 0;
  },

  async getDeviceOwnerId(clientId: string): Promise<string | null> {
    const rows = await getDb().select({ ownerId: clients.ownerId }).from(clients).where(eq(clients.id, clientId)).limit(1);
    return rows[0]?.ownerId ?? null;
  },

  async getOrCreateUserDeviceSecret(userId: string): Promise<string> {
    const d = getDb();
    const rows = await d.select({ deviceSecret: user.deviceSecret }).from(user).where(eq(user.id, userId)).limit(1);
    if (rows[0]?.deviceSecret) {
      if (deviceSecretsCache) deviceSecretsCache.set(userId, rows[0].deviceSecret);
      return rows[0].deviceSecret;
    }
    const secret = crypto.randomBytes(24).toString('base64url');
    await d.update(user).set({ deviceSecret: secret, updatedAt: new Date() }).where(eq(user.id, userId));
    if (deviceSecretsCache) deviceSecretsCache.set(userId, secret);
    return secret;
  },

  async getAllDeviceSecrets(): Promise<Array<{ userId: string; deviceSecret: string }>> {
    if (deviceSecretsCache) {
      return Array.from(deviceSecretsCache.entries()).map(([userId, deviceSecret]) => ({ userId, deviceSecret }));
    }
    const rows = await getDb().select({ userId: user.id, deviceSecret: user.deviceSecret }).from(user);
    const filtered = rows.filter((r): r is { userId: string; deviceSecret: string } => !!r.deviceSecret);
    deviceSecretsCache = new Map(filtered.map(r => [r.userId, r.deviceSecret]));
    return filtered;
  },

  invalidateDeviceSecretsCache(): void {
    deviceSecretsCache = null;
  },
};
