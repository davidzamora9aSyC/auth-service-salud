import { AccountRole, AccountStatus } from '@prisma/client';
import * as argon2 from 'argon2';
import { AuthService } from './auth.service';
import { assertSignupPassword } from './signup-password';

jest.mock('nanoid', () => ({ nanoid: jest.fn() }));

describe('signup password policy', () => {
  const weakPassword = '123456789012345';
  const passphrase = 'azúcar mapa tren verde';
  const email = 'paciente.pruebas@example.com';

  it.each([
    '12345678',
    weakPassword,
    'Password12345678!',
    'Contraseña123456!',
    'aaaaaaaaaaaaaaa!',
    '   corta123   ',
    email,
    'paciente.pruebas',
  ])('rejects short or predictable passwords (%s)', (password) => {
    expect(() => assertSignupPassword(password, email)).toThrow();
  });

  it('accepts a passphrase with spaces and accents', () => {
    expect(() => assertSignupPassword(passphrase, email)).not.toThrow();
  });

  it('rejects the password before persisting a new account', async () => {
    const create = jest.fn();
    const service: AuthService = Object.assign(Object.create(AuthService.prototype), {
      prisma: { account: { findUnique: jest.fn().mockResolvedValue(null), create } },
    });

    await expect(service.register({
      email,
      password: weakPassword,
      phoneNumber: '+573001234567',
      role: AccountRole.PATIENT,
    })).rejects.toMatchObject({ response: { code: 'WEAK_SIGNUP_PASSWORD' } });
    expect(create).not.toHaveBeenCalled();
  });

  it('allows a saved password at login and when adding another role', async () => {
    const savedPassword = '12345678';
    const salt = 'test-salt';
    const account = {
      id: 'existing-account',
      role: AccountRole.PATIENT,
      status: AccountStatus.ACTIVE,
      salt,
      passwordHash: await argon2.hash(savedPassword + salt),
    };
    const addRoleToAccount = jest.fn().mockResolvedValue({ accessToken: 'role-token' });
    const service: AuthService = Object.assign(Object.create(AuthService.prototype), {
      prisma: { account: { findUnique: jest.fn().mockResolvedValue(account) } },
      demoAccounts: { acceptPassword: async () => false, prepareLogin: async () => account },
      resolveSessionRole: jest.fn().mockResolvedValue(AccountRole.PATIENT),
      getAvailableRoles: jest.fn().mockResolvedValue([AccountRole.PATIENT]),
      getAvailableProductAccess: jest.fn().mockResolvedValue([]),
      issueTokens: jest.fn().mockResolvedValue({ accessToken: 'login-token' }),
      recordLoginHistory: jest.fn(),
      addRoleToAccount,
    });

    await expect(service.login({ email, password: savedPassword }))
      .resolves.toMatchObject({ requiresTwoFactor: false, accessToken: 'login-token' });
    await expect(service.register({
      email,
      password: savedPassword,
      phoneNumber: '+573001234567',
      role: AccountRole.CLINIC,
    })).resolves.toMatchObject({ accessToken: 'role-token' });
    expect(addRoleToAccount).toHaveBeenCalledTimes(1);
  });
});
