const { test } = require('node:test');
const assert = require('node:assert/strict');
const argon2 = require('argon2');
const { AuthService } = require('../dist/src/auth/auth.service');

for (const route of ['enter', 'register']) {
  test(`MeuRed ${route} preserva suspensiones y solo activa accesos nuevos o pendientes`, async () => {
    const password = 'passphrase-for-local-testing';
    const account = {
      id: 'doctor', role: 'DOCTOR', email: 'doctor@example.test', status: 'ACTIVE',
      salt: 'test', passwordHash: await argon2.hash(password + 'test'),
    };
    for (const status of ['SUSPENDED', 'DISABLED', 'PENDING', 'ACTIVE', null]) {
      const identity = { accountId: account.id, product: 'MEURED', role: 'DOCTOR' };
      let access = status ? { ...identity, status } : null;
      const service = Object.create(AuthService.prototype);
      service.prisma = {
        account: { findUnique: async () => account },
        accountProductAccess: {
          findFirst: async () => access?.status === 'ACTIVE' ? access : null,
          findMany: async () => [access],
          updateMany: async ({ where, data }) => {
            assert.deepEqual(where, { ...identity, status: 'PENDING' });
            if (access?.status === where.status) Object.assign(access, data);
          },
          upsert: async ({ where, create, update }) => {
            assert.deepEqual(where.accountId_product_role, identity);
            access = access ? { ...access, ...update } : create;
            return access;
          },
        },
      };
      service.issueTokens = async (_, options) => ({ granted: options.productAccess.status });
      service.registrationPrefill = { ensureMeuredProfile: async () => {} };
      const attempt = route === 'enter'
        ? service.enterMeuredFromSession(account.id)
        : service.registerMeured({ email: account.email, password, role: account.role });
      if (['SUSPENDED', 'DISABLED'].includes(status)) {
        await assert.rejects(attempt, { status: 401 });
        assert.equal(access.status, status);
      } else {
        assert.equal((await attempt).granted, 'ACTIVE');
      }
    }
  });
}
