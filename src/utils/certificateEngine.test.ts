import test from 'node:test';
import assert from 'node:assert/strict';
import { ALL_COURSES } from '../data/curriculumIndex';
import { getCourseLessonIds } from './courseProgress';
import {
  buildEarnedCertificates,
  buildVerificationUrl,
  computeCredentialChecksum,
  computeCredentialSignature,
  verifyCredentialId,
} from './certificateEngine';

test('computeCredentialChecksum, signature, and QR URL generate verifiable credentials', () => {
  const targetCourse = ALL_COURSES[0];
  const lessonIds = getCourseLessonIds(targetCourse);

  const certs = buildEarnedCertificates(
    ALL_COURSES,
    {
      completedLessons: lessonIds,
      completedLabs: [targetCourse.labId],
      examScores: { [targetCourse.id]: 95 },
    },
    'Alex Mercer'
  );

  assert.equal(certs.length, 1);
  assert.equal(certs[0].courseCode, targetCourse.code);
  assert.equal(
    certs[0].credentialId,
    computeCredentialChecksum(targetCourse.code, 'Alex Mercer', 95)
  );
  assert.ok(certs[0].signature.startsWith('SIG-SHA256-'));
  assert.equal(
    certs[0].signature,
    computeCredentialSignature(
      certs[0].credentialId,
      'Alex Mercer',
      95,
      certs[0].issuedDate
    )
  );

  const checkOk = verifyCredentialId(certs[0].credentialId, certs, certs[0].signature);
  assert.equal(checkOk.valid, true);
  assert.equal(checkOk.certificate?.recipientName, 'Alex Mercer');

  const qrUrl = buildVerificationUrl('https://redline.academy', certs[0]);
  const checkQr = verifyCredentialId(qrUrl, certs);
  assert.equal(checkQr.valid, true);

  const checkTamperedSig = verifyCredentialId(
    certs[0].credentialId,
    certs,
    'SIG-SHA256-0000000000000000'
  );
  assert.equal(checkTamperedSig.valid, false);

  const checkFail = verifyCredentialId('RLA-2026-FAKE-0000', certs);
  assert.equal(checkFail.valid, false);
});
