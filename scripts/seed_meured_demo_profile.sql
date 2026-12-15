BEGIN;

INSERT INTO meured."MeuredProfile" (
  id, "authUserId", kind, "firstName", "lastName", "displayName", bio, "createdAt", "updatedAt"
)
VALUES
  (
    'eeeeeeee-eeee-eeee-eeee-eeeeeeeeeee1',
    '3f1287ff-cae4-4bcd-9bf3-d55a6b9fbe79',
    'DOCTOR',
    'Ana',
    'Demo',
    'Ana Demo',
    'Médica general en Bogotá. Esta ficha es de la cuenta de demostración: consultorio activo, casos de hipertensión y farmacología, y participación en los foros de MeuRed.',
    now(),
    now()
  ),
  (
    'eeeeeeee-eeee-eeee-eeee-eeeeeeeeeee2',
    'demo-u1',
    'DOCTOR',
    'Laura',
    'Gómez',
    'Laura Gómez',
    'Medicina interna. Comparte casos de consulta y recursos para el bienestar en residencia.',
    now(),
    now()
  ),
  (
    'eeeeeeee-eeee-eeee-eeee-eeeeeeeeeee3',
    'demo-u2',
    'DOCTOR',
    'Camilo',
    'Restrepo',
    'Camilo Restrepo',
    'Cardiología. Discute casos clínicos y el uso responsable de herramientas en consulta.',
    now(),
    now()
  ),
  (
    'eeeeeeee-eeee-eeee-eeee-eeeeeeeeeee4',
    'demo-u3',
    'RESEARCHER',
    'Sara',
    'Molina',
    'Sara Molina',
    'Investigación clínica. Resume evidencia reciente para aplicarla en el consultorio.',
    now(),
    now()
  )
ON CONFLICT ("authUserId") DO UPDATE
SET
  "firstName" = EXCLUDED."firstName",
  "lastName" = EXCLUDED."lastName",
  "displayName" = EXCLUDED."displayName",
  bio = EXCLUDED.bio,
  "updatedAt" = now();

INSERT INTO meured."MeuredProfileStats" (
  id, "authUserId", "followersCount", "followingCount", "friendsCount", "postsCount", "commentsCount", "createdAt", "updatedAt"
)
VALUES
  ('ffffffff-ffff-ffff-ffff-fffffffffff1', '3f1287ff-cae4-4bcd-9bf3-d55a6b9fbe79', 18, 12, 6, 3, 2, now(), now()),
  ('ffffffff-ffff-ffff-ffff-fffffffffff2', 'demo-u1', 42, 20, 11, 2, 2, now(), now()),
  ('ffffffff-ffff-ffff-ffff-fffffffffff3', 'demo-u2', 27, 15, 8, 2, 0, now(), now()),
  ('ffffffff-ffff-ffff-ffff-fffffffffff4', 'demo-u3', 31, 9, 4, 1, 1, now(), now())
ON CONFLICT ("authUserId") DO UPDATE
SET
  "followersCount" = EXCLUDED."followersCount",
  "followingCount" = EXCLUDED."followingCount",
  "friendsCount" = EXCLUDED."friendsCount",
  "postsCount" = EXCLUDED."postsCount",
  "commentsCount" = EXCLUDED."commentsCount",
  "updatedAt" = now();

INSERT INTO meured."MeuredUserSettings" (
  id, "authUserId", "privacyLevel", "allowFollowers", "allowFriendRequests", "showEmail", "showPhone", "createdAt", "updatedAt"
)
VALUES
  (
    '99999999-9999-9999-9999-999999999991',
    '3f1287ff-cae4-4bcd-9bf3-d55a6b9fbe79',
    'MEMBERS_ONLY',
    true,
    true,
    false,
    false,
    now(),
    now()
  )
ON CONFLICT ("authUserId") DO NOTHING;

INSERT INTO meured."MeuredCredentialVerification" (
  id, "authUserId", status, method, "submittedAt", "reviewedAt", notes, "createdAt", "updatedAt"
)
VALUES
  (
    '99999999-9999-9999-9999-999999999992',
    '3f1287ff-cae4-4bcd-9bf3-d55a6b9fbe79',
    'VERIFIED',
    'MANUAL_DOC_REVIEW',
    now() - interval '30 days',
    now() - interval '28 days',
    'Verificación de demostración para la cuenta doctor.activo.',
    now(),
    now()
  )
ON CONFLICT ("authUserId") DO UPDATE
SET status = EXCLUDED.status, "updatedAt" = now();

COMMIT;
