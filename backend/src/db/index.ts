import crypto from 'crypto';
import { drizzle } from 'drizzle-orm/neon-http';
import { neon } from '@neondatabase/serverless';
import { eq, and, desc, sql, count, lt, gt, inArray, or, ne } from 'drizzle-orm';
import { S3Client, PutObjectCommand, GetObjectCommand, DeleteObjectCommand } from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';
import * as schema from './schema.js';
import { log } from '../utils/logger.js';
import {
  user, session, account, clients, clientData, clientFiles, logs,
  buildRecords, settings, loginAttempts, commands, jwtSecret,
} from './schema.js';
import { resolvePermissions } from '../types/index.js';
import type { Permission, UserRole } from '../types/index.js';

export type DB = ReturnType<typeof drizzle<typeof schema>>;
let dbInstance: DB | null = null;
let logPruneCounter = 0;
let deviceSecretsCache: Map<string, string> | null = null;

// R2 Client
let r2Client: S3Client | null = null;

function getR2Client(): S3Client {
  if (!r2Client) {
    const accountId = process.env.R2_ACCOUNT_ID;
    const accessKeyId = process.env.R2_ACCESS_KEY_ID;
    const secretAccessKey = process.env.R2_SECRET_ACCESS_KEY;
    if (!accountId || !accessKeyId || !secretAccessKey) {
      throw new Error('R2 credentials not configured');
    }
    r2Client = new S3Client({
      region: 'auto',
      endpoint: `https://${accountId}.r2.cloudflarestorage.com`,
      credentials: { accessKeyId, secretAccessKey },
    });
  }
  return r2Client;
}

export function getDb(): DB {
  if (!dbInstance) throw new Error('Database not initialized. Call initDb() first.');
  return dbInstance;
}

export function initDb(): DB {
  const databaseUrl = process.env.DATABASE_URL;
  if (!databaseUrl) throw new Error('DATABASE_URL is not set');
  const sql = neon(databaseUrl);
  dbInstance = drizzle(sql, { schema });
  return dbInstance;
}

export function closeDb(): void {
  dbInstance = null;
}

// R2 Upload / Download Helpers
export async function uploadToR2(key: string, body: Buffer, contentType: string): Promise<void> {
  const client = getR2Client();
  await client.send(new PutObjectCommand({
    Bucket: process.env.R2_BUCKET_NAME!,
    Key: key,
    Body: body,
    ContentType: contentType,
  }));
}

export async function getR2SignedUrl(key: string, expiresIn = 3600): Promise<string> {
  const client = getR2Client();
  const command = new GetObjectCommand({
    Bucket: process.env.R2_BUCKET_NAME!,
    Key: key,
  });
  return getSignedUrl(client, command, { expiresIn });
}

export async function deleteFromR2(key: string): Promise<void> {
  const client = getR2Client();
  await client.send(new DeleteObjectCommand({
    Bucket: process.env.R2_BUCKET_NAME!,
    Key: key,
  }));
}

export const dbHelpers = {
  // All database operations must be async
  async getOrCreateClientData(clientId: string, dataType: string): Promise<string> {
    const d = getDb();
    const row = await d.select({ data: clientData.data })
      .from(clientData)
      .where(and(eq(clientData.clientId, clientId), eq(clientData.dataType, dataType)))
      .get();
    if (row) return row.data ?? '[]';
    await d.insert(clientData).values({ clientId, dataType, data: '[]' })
      .onConflictDoNothing().run();
    const retry = await d.select({ data: clientData.data })
      .from(clientData)
      .where(and(eq(clientData.clientId, clientId), eq(clientData.dataType, dataType)))
      .get();
    return retry?.data ?? '[]';
  },

  async setClientData(clientId: string, dataType: string, data: string): Promise<void> {
    await getDb().insert(clientData).values({ clientId, dataType, data })
      .onConflictDoUpdate({
        target: [clientData.clientId, clientData.dataType],
        set: { data, updatedAt: new Date() },
      }).run();
  },

  // addClientFile now uploads to R2 first, then stores the Key
  async addClientFile(clientId: string, fileType: string, originalName: string, mimeType: string, data: Buffer, fileSize: number): Promise<void> {
    const r2Key = `clients/${clientId}/${fileType}/${Date.now()}-${originalName}`;
    await uploadToR2(r2Key, data, mimeType || 'application/octet-stream');
    await getDb().insert(clientFiles).values({
      clientId, fileType, originalName, mimeType, r2Key, fileSize,
    }).run();
  },

  async getClientFiles(clientId: string, fileType: string): Promise<Array<{
    id: number; originalName: string; mimeType: string | null; fileSize: number | null; createdAt: Date | null; fileType: string; r2Key: string;
  }>> {
    const d = getDb();
    return d.select({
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
      .orderBy(desc(clientFiles.createdAt))
      .all();
  },

  async addLog(type: string, category: string, message: string, details?: string): Promise<void> {
    const d = getDb();
    await d.insert(logs).values({ type, category, message, details: details || null }).run();
    logPruneCounter++;
    if (logPruneCounter >= 100) {
      logPruneCounter = 0;
      const cutoffRow = await d.select({ createdAt: logs.createdAt })
        .from(logs)
        .orderBy(desc(logs.createdAt))
        .limit(1)
        .offset(9999)
        .all();
      if (cutoffRow.length > 0 && cutoffRow[0].createdAt) {
        await d.delete(logs).where(lt(logs.createdAt, cutoffRow[0].createdAt)).run();
      }
    }
  },

  async cleanExpiredSessions(): Promise<number> {
    const d = getDb();
    const result = await d.delete(session).where(lt(session.expiresAt, new Date())).run();
    return result.rowCount ?? 0;
  },

  async checkLoginAttempts(ip: string, maxAttempts: number, windowMs: number, identifier?: string): Promise<boolean> {
    const d = getDb();
    const cutoff = new Date(Date.now() - windowMs);
    const id = identifier || ip;
    const result = await d.select({ count: count() })
      .from(loginAttempts)
      .where(and(eq(loginAttempts.identifier, id), gt(loginAttempts.attemptedAt, cutoff)))
      .get();
    return (result?.count ?? 0) >= maxAttempts;
  },

  async recordLoginAttempt(ip: string, identifier?: string): Promise<void> {
    await getDb().insert(loginAttempts).values({ ip, identifier: identifier || ip }).run();
  },

  async cleanLoginAttempts(olderThanMs: number): Promise<number> {
    const d = getDb();
    const result = await d.delete(loginAttempts).where(lt(loginAttempts.attemptedAt, new Date(Date.now() - olderThanMs))).run();
    return result.rowCount ?? 0;
  },

  async getOrCreateJwtSecret(): Promise<string> {
    if (process.env.BETTER_AUTH_SECRET) return process.env.BETTER_AUTH_SECRET;
    try {
      const d = getDb();
      const row = await d.select({ secret: jwtSecret.secret }).from(jwtSecret).where(eq(jwtSecret.id, 1)).get();
      if (row?.secret && row.secret.length >= 32) return row.secret;
      const secret = crypto.randomBytes(48).toString('base64url');
      await d.insert(jwtSecret).values({ id: 1, secret })
        .onConflictDoUpdate({ target: jwtSecret.id, set: { secret } }).run();
      return secret;
    } catch {
      log.error('No auth secret in DB, using ephemeral');
      return crypto.randomBytes(48).toString('base64url');
    }
  },

  async getUserByUsernameOrEmail(identifier: string): Promise<typeof schema.user.$inferSelect | undefined> {
    const d = getDb();
    const lowerIdent = identifier.toLowerCase();
    return d.select().from(user).where(
      or(eq(sql`LOWER(${user.username})`, lowerIdent), eq(sql`LOWER(${user.email})`, lowerIdent))
    ).get();
  },

  async getUserById(id: string): Promise<typeof schema.user.$inferSelect | undefined> {
    return getDb().select().from(user).where(eq(user.id, id)).get();
  },

  async getAllUsers(): Promise<Array<typeof schema.user.$inferSelect>> {
    return getDb().select().from(user).orderBy(desc(user.createdAt)).all();
  },

  async updateUser(id: string, data: { username?: string; email?: string; role?: 'admin' | 'user'; permissions?: string; isDefault?: number; lastLogin?: Date }): Promise<boolean> {
    const result = await getDb().update(user).set({ ...data, updatedAt: new Date() } as any).where(eq(user.id, id)).run();
    return (result.rowCount ?? 0) > 0;
  },

  async updateUserPassword(userId: string, passwordHash: string): Promise<boolean> {
    const result = await getDb().update(account).set({ password: passwordHash, updatedAt: new Date() })
      .where(and(eq(account.userId, userId), eq(account.providerId, 'credential'))).run();
    return (result.rowCount ?? 0) > 0;
  },

  async deleteUser(id: string): Promise<string[]> {
    const d = getDb();
    const affectedDevices = await d.select({ id: clients.id }).from(clients).where(eq(clients.ownerId, id)).all();
    await d.transaction(async (tx) => {
      await tx.update(clients).set({ ownerId: null }).where(eq(clients.ownerId, id)).run();
      await tx.delete(buildRecords).where(eq(buildRecords.userId, id)).run();
      await tx.delete(user).where(eq(user.id, id)).run();
    });
    deviceSecretsCache = null;
    return affectedDevices.map(d => d.id);
  },

  async getAdminCount(): Promise<number> {
    const result = await getDb().select({ count: count() }).from(user).where(eq(user.role, 'admin')).get();
    return result?.count ?? 0;
  },

  async getUserPermissions(id: string): Promise<Permission[]> {
    const row = await getDb().select({ role: user.role, permissions: user.permissions }).from(user).where(eq(user.id, id)).get();
    if (!row) return [];
    return resolvePermissions(row.role as UserRole, row.permissions);
  },

  async getUserSessions(userId: string): Promise<Array<typeof schema.session.$inferSelect>> {
    return getDb().select().from(session)
      .where(and(eq(session.userId, userId), gt(session.expiresAt, new Date())))
      .orderBy(desc(session.createdAt))
      .all();
  },

  async getSessionByToken(token: string): Promise<typeof schema.session.$inferSelect | null> {
    const d = getDb();
    const row = await d.select().from(session).where(eq(session.token, token)).get();
    if (!row) return null;
    if (row.expiresAt < new Date()) {
      await d.delete(session).where(eq(session.id, row.id)).run();
      return null;
    }
    return row;
  },

  async deleteSessionById(sessionId: string): Promise<boolean> {
    const result = await getDb().delete(session).where(eq(session.id, sessionId)).run();
    return (result.rowCount ?? 0) > 0;
  },

  async deleteOtherSessions(userId: string, keepToken: string): Promise<number> {
    const result = await getDb().delete(session)
      .where(and(eq(session.userId, userId), ne(session.token, keepToken))).run();
    return result.rowCount ?? 0;
  },

  async createCommand(id: string, clientId: string, cmdType: string, params: string): Promise<void> {
    await getDb().insert(commands).values({ id, clientId, cmdType, params, status: 'sent' }).run();
  },

  async updateCommandStatus(id: string, status: 'delivered' | 'responded' | 'failed', summary?: string): Promise<void> {
    const updates: Record<string, unknown> = { status };
    if (status === 'delivered') updates.deliveredAt = new Date();
    if (status === 'responded') {
      updates.respondedAt = new Date();
      if (summary) updates.responseSummary = summary;
    }
    await getDb().update(commands).set(updates).where(eq(commands.id, id)).run();
  },

  async getPendingCommandForClient(clientId: string, cmdType: string): Promise<{ id: string; status: string } | undefined> {
    return getDb().select({ id: commands.id, status: commands.status })
      .from(commands)
      .where(and(eq(commands.clientId, clientId), eq(commands.cmdType, cmdType), inArray(commands.status, ['sent', 'delivered'])))
      .orderBy(desc(commands.sentAt))
      .limit(1)
      .get();
  },

  async markAllPendingCommandsResponded(clientId: string, cmdType: string, summary?: string): Promise<string[]> {
    const d = getDb();
    const pending = await d.select({ id: commands.id })
      .from(commands)
      .where(and(eq(commands.clientId, clientId), eq(commands.cmdType, cmdType), inArray(commands.status, ['sent', 'delivered'])))
      .all();
    if (pending.length === 0) return [];
    const ids = pending.map(p => p.id);
    await d.update(commands).set({ status: 'responded', respondedAt: new Date(), responseSummary: summary ?? null })
      .where(and(eq(commands.clientId, clientId), eq(commands.cmdType, cmdType), inArray(commands.id, ids))).run();
    return ids;
  },

  async markCommandResponded(commandId: string, summary?: string): Promise<boolean> {
    const result = await getDb().update(commands).set({ status: 'responded', respondedAt: new Date(), responseSummary: summary ?? null })
      .where(eq(commands.id, commandId)).run();
    return (result.rowCount ?? 0) > 0;
  },

  async cleanOldCommands(maxAgeMs: number = 24 * 60 * 60 * 1000): Promise<number> {
    const result = await getDb().delete(commands).where(lt(commands.sentAt, new Date(Date.now() - maxAgeMs))).run();
    return result.rowCount ?? 0;
  },

  async assignDevice(clientId: string, ownerId: string): Promise<boolean> {
    const result = await getDb().update(clients).set({ ownerId }).where(eq(clients.id, clientId)).run();
    return (result.rowCount ?? 0) > 0;
  },

  async unassignDevice(clientId: string): Promise<boolean> {
    const result = await getDb().update(clients).set({ ownerId: null }).where(eq(clients.id, clientId)).run();
    return (result.rowCount ?? 0) > 0;
  },

  async getDeviceOwnerId(clientId: string): Promise<string | null> {
    const row = await getDb().select({ ownerId: clients.ownerId }).from(clients).where(eq(clients.id, clientId)).get();
    return row?.ownerId ?? null;
  },

  async getOrCreateUserDeviceSecret(userId: string): Promise<string> {
    const d = getDb();
    const row = await d.select({ deviceSecret: user.deviceSecret }).from(user).where(eq(user.id, userId)).get();
    if (row?.deviceSecret) {
      if (deviceSecretsCache) deviceSecretsCache.set(userId, row.deviceSecret);
      return row.deviceSecret;
    }
    const secret = crypto.randomBytes(24).toString('base64url');
    await d.update(user).set({ deviceSecret: secret, updatedAt: new Date() }).where(eq(user.id, userId)).run();
    if (deviceSecretsCache) deviceSecretsCache.set(userId, secret);
    return secret;
  },

  async getAllDeviceSecrets(): Promise<Array<{ userId: string; deviceSecret: string }>> {
    if (deviceSecretsCache) {
      return Array.from(deviceSecretsCache.entries()).map(([userId, deviceSecret]) => ({ userId, deviceSecret }));
    }
    const rows = await getDb().select({ userId: user.id, deviceSecret: user.deviceSecret }).from(user).all();
    const filtered = rows.filter((r): r is { userId: string; deviceSecret: string } => !!r.deviceSecret);
    deviceSecretsCache = new Map(filtered.map(r => [r.userId, r.deviceSecret]));
    return filtered;
  },

  invalidateDeviceSecretsCache(): void {
    deviceSecretsCache = null;
  },
};
