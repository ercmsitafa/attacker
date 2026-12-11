import test from 'node:test';
import assert from 'node:assert/strict';
import { computeCourseCompletion, filterCourses, gradeExam } from './courseProgress';
import { Course, LearningProgressState } from '../types/curriculum';

const MOCK_COURSE: Course = {
  id: 'net-sec',
  code: 'SEC-301',
  title: 'Network Exploitation & Packet Forensics',
  subtitle: 'Raw sockets, evasion, and PCAP threat hunting',
  track: 'Offensive & Network',
  difficulty: 'Advanced',
  durationHours: 14.5,
  tools: ['Wireshark', 'Nmap', 'iptables'],
  prerequisites: ['TCP/IP fundamentals'],
  outcomes: ['Analyze PCAPs'],
  labId: 'pcap-hunter',
  labTitle: 'PCAP Hunter Lab',
  labSummary: 'Inspect packet streams',
  modules: [
    {
      id: 'm1',
      number: '01',
      title: 'TCP/IP Stack',
      objective: 'Analyze handshakes',
      lessons: [
        {
          id: 'l1',
          title: 'SYN Mechanics',
          durationMinutes: 25,
          frameworkRef: 'RFC 9293',
          summary: 'Summary',
          architectureOverview: ['Overview'],
          attackMechanics: {
            heading: 'Attack',
            points: ['Point 1'],
            artifact: { title: 'Scan', language: 'bash', code: 'nmap -sS' },
          },
          defenseCountermeasures: {
            heading: 'Defense',
            points: ['Point 1'],
            artifact: { title: 'Rule', language: 'bash', code: 'iptables' },
          },
          knowledgeCheck: {
            question: 'Q?',
            options: ['A', 'B'],
            correctIndex: 0,
            explanation: 'Because A.',
          },
        },
        {
          id: 'l2',
          title: 'DNS Tunneling',
          durationMinutes: 30,
          frameworkRef: 'MITRE T1071.004',
          summary: 'Summary',
          architectureOverview: ['Overview'],
          attackMechanics: {
            heading: 'Attack',
            points: ['Point 1'],
            artifact: { title: 'Tunnel', language: 'bash', code: 'iodine' },
          },
          defenseCountermeasures: {
            heading: 'Defense',
            points: ['Point 1'],
            artifact: { title: 'RPZ', language: 'text', code: 'RPZ' },
          },
          knowledgeCheck: {
            question: 'Q?',
            options: ['A', 'B'],
            correctIndex: 1,
            explanation: 'Because B.',
          },
        },
      ],
    },
  ],
  exam: [
    {
      id: 'q1',
      scenario: 'S1',
      question: 'Q1',
      options: ['A', 'B', 'C', 'D'],
      correctIndex: 1,
      explanation: 'E1',
      domain: 'Network',
    },
    {
      id: 'q2',
      scenario: 'S2',
      question: 'Q2',
      options: ['A', 'B', 'C', 'D'],
      correctIndex: 2,
      explanation: 'E2',
      domain: 'Network',
    },
  ],
};

test('filterCourses filters by track, difficulty, and search query', () => {
  const byTrack = filterCourses([MOCK_COURSE], {
    track: 'Application Security',
    difficulty: 'All',
    query: '',
  });
  assert.equal(byTrack.length, 0);

  const byQuery = filterCourses([MOCK_COURSE], {
    track: 'All',
    difficulty: 'Advanced',
    query: 'wireshark',
  });
  assert.equal(byQuery.length, 1);
});

test('computeCourseCompletion calculates progress and certificate eligibility', () => {
  const emptyProgress: LearningProgressState = {
    completedLessons: [],
    completedLabs: [],
    examScores: {},
  };
  const s0 = computeCourseCompletion(MOCK_COURSE, emptyProgress);
  assert.equal(s0.percentComplete, 0);
  assert.equal(s0.certificateEarned, false);

  const partialProgress: LearningProgressState = {
    completedLessons: ['l1'],
    completedLabs: ['pcap-hunter'],
    examScores: { 'net-sec': 85 },
  };
  const s1 = computeCourseCompletion(MOCK_COURSE, partialProgress);
  assert.equal(s1.completedLessonsCount, 1);
  assert.equal(s1.percentComplete, 65); // 35 + 15 + 15
  assert.equal(s1.certificateEarned, false);

  const fullProgress: LearningProgressState = {
    completedLessons: ['l1', 'l2'],
    completedLabs: ['pcap-hunter'],
    examScores: { 'net-sec': 100 },
  };
  const s2 = computeCourseCompletion(MOCK_COURSE, fullProgress);
  assert.equal(s2.percentComplete, 100);
  assert.equal(s2.certificateEarned, true);
});

test('gradeExam grades scenario responses and determines 80% pass threshold', () => {
  const fail = gradeExam(MOCK_COURSE.exam, { q1: 1, q2: 0 });
  assert.equal(fail.scorePercent, 50);
  assert.equal(fail.passed, false);

  const pass = gradeExam(MOCK_COURSE.exam, { q1: 1, q2: 2 });
  assert.equal(pass.scorePercent, 100);
  assert.equal(pass.passed, true);
});
