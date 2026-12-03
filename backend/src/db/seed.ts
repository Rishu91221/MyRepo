import { hashPassword, verifyPassword } from 'better-auth/crypto';
import { getDb } from './index.js';
import { user as userTable, settings } from './schema.js';
import { eq } from 'drizzle-orm';
import { initAuth } from '../auth/index.js';
import { ALL_PERMISSIONS } from '../types/index.js';
import { log } from '../utils/logger.js';
import crypto from 'crypto';

export const DEFAULT_ADMIN_USERNAME = 'admin';
export const DEFAULT_ADMIN_EMAIL = 'admin@fason.com';
const SEED_FLAG_KEY = 'seed.defaultAdmin.done';
const SETUP_COMPLETE_KEY = 'setup.complete';

function generateRandomPassword(): string {
  const words = ['amber', 'birch', 'coral', 'delta', 'ember', 'frost', 'grove',
    'haven', 'ivory', 'jade', 'kelp', 'lunar', 'maple', 'norse', 'onyx',
    'pine', 'quartz', 'river', 'sage', 'tide', 'umber', 'violet', 'willow',
    'xenon', 'yarrow', 'zephyr'];
  const w1 = words[Math.floor(Math.random() * words.length)];
  const w2 = words[Math.floor(Math.random() * words.length)];
  const w3 = words[Math.floor(Math.random() * words.length)];
  const num = crypto.randomInt(1000, 9999);
  return `${w1}-${w2}-${w3}-${num}`;
}

export const hashPasswordScrypt = hashPassword;
export const verifyPasswordScrypt = (password: string, hash: string) => verifyPassword({ password, hash });

export async function seedDefaultUser(): Promise<void> {
  const d = getDb();

  // Check if setup is already complete
  const setupCompleteRows = await d.select({ value: settings.value })
    .from(settings)
    .where(eq(settings.key, SETUP_COMPLETE_KEY))
    .limit(1);
  if (setupCompleteRows[0]?.value === '1') {
    return;
  }

  // Check if the default admin seed has already run
  const seedFlagRows = await d.select({ value: settings.value })
    .from(settings)
    .where(eq(settings.key, SEED_FLAG_KEY))
    .limit(1);
  if (seedFlagRows[0]?.value === '1') {
    return;
  }

  // Check if a default user already exists
  const existingRows = await d.select({ id: userTable.id })
    .from(userTable)
    .where(eq(userTable.isDefault, 1))
    .limit(1);
  if (existingRows[0]) {
    await d.insert(settings).values({ key: SEED_FLAG_KEY, value: '1' })
      .onConflictDoUpdate({ target: settings.key, set: { value: '1' } });
    return;
  }

  const username = process.env.ADMIN_USERNAME?.trim() || DEFAULT_ADMIN_USERNAME;
  const email = process.env.ADMIN_EMAIL?.trim() || DEFAULT_ADMIN_EMAIL;
  const hasEnvPassword = !!process.env.ADMIN_PASSWORD?.trim();
  const password = hasEnvPassword ? process.env.ADMIN_PASSWORD!.trim() : generateRandomPassword();

  try {
    const auth = await initAuth();
    const signUpRes: any = await auth.api.signUpEmail({
      body: {
        email,
        password,
        name: username,
        username,
      },
    } as any);

    const userId = signUpRes?.user?.id;
    if (!userId) {
      throw new Error('Better Auth signUpEmail did not return a user id');
    }

    await d.update(userTable).set({
      role: 'admin',
      isDefault: 1,
      permissions: JSON.stringify(ALL_PERMISSIONS),
      updatedAt: new Date(),
    }).where(eq(userTable.id, userId));

    await d.insert(settings).values({ key: SEED_FLAG_KEY, value: '1' })
      .onConflictDoUpdate({ target: settings.key, set: { value: '1' } });

    await d.insert(settings).values({ key: SETUP_COMPLETE_KEY, value: '1' })
      .onConflictDoUpdate({ target: settings.key, set: { value: '1' } });

    if (hasEnvPassword) {
      log.warn('Admin created from env, setup complete');
    } else {
      log.warn('=========================================================');
      log.warn('  Default admin created (setup not yet completed)');
      log.warn(`  Username: ${username}`);
      log.warn(`  Email:    ${email}`);
      log.warn(`  Password: ${password}`);
      log.warn('  IMPORTANT: Copy this password now and change it after login.');
      log.warn('=========================================================');
    }
  } catch (err) {
    log.error(`Seed failed: ${err instanceof Error ? err.message : String(err)}`);
  }
}
