import { BadRequestException } from '@nestjs/common';

const minimumLength = 15;
const commonPasswords = new Set([
  'admin',
  'administrador',
  'bienvenido',
  'changeme',
  'contrasena',
  'contraseña',
  'iloveyou',
  'letmein',
  'meudoc',
  'mypassword',
  'password',
  'passwordpassword',
  'qwerty',
  'qwertyuiop',
  'tequiero',
  'welcome',
]);
const sequences = [
  '0123456789',
  '9876543210',
  'abcdefghijklmnopqrstuvwxyz',
  'zyxwvutsrqponmlkjihgfedcba',
  'qwertyuiopasdfghjklzxcvbnm',
];

export function assertSignupPassword(password: string, normalizedEmail: string): void {
  const comparable = password.trim().normalize('NFKC').toLowerCase();
  if (Array.from(password.trim()).length < minimumLength) {
    rejectPassword(`La contraseña nueva debe tener al menos ${minimumLength} caracteres.`);
  }

  const base = comparable.replace(/[^\p{L}]+/gu, '');
  const pattern = comparable.replace(/[^\p{L}\p{N}]/gu, '');
  const email = normalizedEmail.normalize('NFKC');
  const isPredictable =
    !pattern ||
    comparable === email ||
    comparable === email.split('@')[0] ||
    commonPasswords.has(base) ||
    /^(.{1,10})\1+$/su.test(pattern) ||
    sequences.some(sequence =>
      sequence.repeat(Math.ceil(pattern.length / sequence.length) + 1).includes(pattern),
    );

  if (isPredictable) {
    rejectPassword('Elige una contraseña menos común. Puedes usar una frase de varias palabras.');
  }
}

function rejectPassword(message: string): never {
  throw new BadRequestException({ statusCode: 400, code: 'WEAK_SIGNUP_PASSWORD', message });
}
