export type CourseTrack =
  | 'Offensive & Network'
  | 'Application Security'
  | 'Defensive & Blue Team'
  | 'Cryptography & IAM'
  | 'Cloud & DevSecOps'
  | 'Malware & Binary'
  | 'Wireless & Air'
  | 'IoT & Devices'
  | 'Emerging Tech & AI'
  | 'Systems & Memory';

export type CourseDifficulty = 'Intermediate' | 'Advanced' | 'Expert';

export interface CodeArtifact {
  title: string;
  language: string;
  code: string;
  caption?: string;
}

export interface MicroCheck {
  question: string;
  options: string[];
  correctIndex: number;
  explanation: string;
}

export interface Lesson {
  id: string;
  title: string;
  durationMinutes: number;
  frameworkRef: string; // e.g., "MITRE ATT&CK T1046 · RFC 9293"
  summary: string;
  architectureOverview: string[];
  attackMechanics: {
    heading: string;
    points: string[];
    artifact: CodeArtifact;
  };
  defenseCountermeasures: {
    heading: string;
    points: string[];
    artifact: CodeArtifact;
  };
  knowledgeCheck: MicroCheck;
}

export interface CourseModule {
  id: string;
  number: string;
  title: string;
  objective: string;
  lessons: Lesson[];
}

export interface ExamQuestion {
  id: string;
  scenario: string;
  question: string;
  codeContext?: string;
  options: string[];
  correctIndex: number;
  explanation: string;
  domain: string;
}

export type LabType =
  | 'pcap-hunter'
  | 'web-exploit'
  | 'siem-sigma'
  | 'crypto-auditor'
  | 'cloud-iam-k8s'
  | 'binary-yara'
  | 'wireless-rf'
  | 'iot-firmware'
  | 'ai-zerotrust'
  | 'rust-cpp-memory'
  | 'ad-kerberos'
  | 'dfir-hunting'
  | 'pqc-quantum'
  | 'api-smuggle-grpc'
  | 'container-breakout'
  | 'cicd-supply-chain'
  | 'c2-evasion-edr'
  | 'telecom-5g-sdr-can'
  | 'smart-contract-zk'
  | 'mcp-agent-fuzz';

export interface Course {
  id: string;
  code: string;
  title: string;
  subtitle: string;
  track: CourseTrack;
  difficulty: CourseDifficulty;
  durationHours: number;
  coverImage?: string;
  tools: string[];
  prerequisites: string[];
  outcomes: string[];
  labId: LabType;
  labTitle: string;
  labSummary: string;
  modules: CourseModule[];
  exam: ExamQuestion[];
}

export interface SkillPath {
  id: string;
  title: string;
  role: string;
  description: string;
  estimatedHours: number;
  courseIds: string[];
  focusAreas: string[];
}

export interface StudyNote {
  id: string;
  courseId: string;
  lessonId: string;
  content: string;
  updatedAt: string;
}

export interface LearningProgressState {
  completedLessons: string[];
  completedLabs: string[];
  examScores: Record<string, number>;
  activeCourseId?: string;
}

export interface MatrixModule {
  id: string;
  code: string;
  track: CourseTrack;
  domain: string;
  title: string;
  frameworkRef: string;
  difficulty: CourseDifficulty;
  durationMinutes: number;
  summary: string;
  attackVector: string;
  defenseControl: string;
  commandExample: string;
  targetHostId:
    | 'corp-web-01'
    | 'edge-iot-gw'
    | 'k8s-worker-03'
    | 'soc-siem-node'
    | 'ad-dc-01'
    | 'llm-rag-api';
  checkQuestion: string;
  checkOptions: [string, string, string, string];
  correctIndex: number;
  rationale: string;
}

export type ActiveView =
  | 'welcome'
  | 'catalog'
  | 'course'
  | 'range'
  | 'labs'
  | 'paths'
  | 'assessments'
  | 'pair';
