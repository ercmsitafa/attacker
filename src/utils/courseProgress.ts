import {
  Course,
  CourseDifficulty,
  CourseTrack,
  ExamQuestion,
  LearningProgressState,
  SkillPath,
} from '../types/curriculum';

export interface CourseFilterCriteria {
  track: CourseTrack | 'All';
  difficulty: CourseDifficulty | 'All';
  query: string;
}

export function filterCourses(courses: Course[], criteria: CourseFilterCriteria): Course[] {
  const normalizedQuery = criteria.query.trim().toLowerCase();

  return courses.filter((course) => {
    if (criteria.track !== 'All' && course.track !== criteria.track) {
      return false;
    }
    if (criteria.difficulty !== 'All' && course.difficulty !== criteria.difficulty) {
      return false;
    }
    if (!normalizedQuery) {
      return true;
    }
    const searchableText = [
      course.code,
      course.title,
      course.subtitle,
      course.track,
      ...course.tools,
      ...course.modules.flatMap((m) => [
        m.title,
        ...m.lessons.map((l) => `${l.title} ${l.frameworkRef}`),
      ]),
    ]
      .join(' ')
      .toLowerCase();

    return searchableText.includes(normalizedQuery);
  });
}

export function getCourseLessonIds(course: Course): string[] {
  return course.modules.flatMap((mod) => mod.lessons.map((lesson) => lesson.id));
}

export interface CourseCompletionSummary {
  completedLessonsCount: number;
  totalLessonsCount: number;
  labCompleted: boolean;
  examBestScore: number | null;
  examPassed: boolean;
  percentComplete: number;
  certificateEarned: boolean;
}

export function computeCourseCompletion(
  course: Course,
  progress: LearningProgressState
): CourseCompletionSummary {
  const lessonIds = getCourseLessonIds(course);
  const completedSet = new Set(progress.completedLessons);
  const completedLessonsCount = lessonIds.filter((id) => completedSet.has(id)).length;
  const totalLessonsCount = lessonIds.length;
  const labCompleted = progress.completedLabs.includes(course.labId);
  const rawScore = progress.examScores[course.id];
  const examBestScore = typeof rawScore === 'number' ? rawScore : null;
  const examPassed = examBestScore !== null && examBestScore >= 80;

  // Weight: lessons 70%, lab 15%, exam pass 15%
  const lessonWeight = totalLessonsCount > 0 ? (completedLessonsCount / totalLessonsCount) * 70 : 0;
  const labWeight = labCompleted ? 15 : 0;
  const examWeight = examPassed ? 15 : 0;
  const percentComplete = Math.round(lessonWeight + labWeight + examWeight);

  const certificateEarned =
    completedLessonsCount === totalLessonsCount &&
    totalLessonsCount > 0 &&
    labCompleted &&
    examPassed;

  return {
    completedLessonsCount,
    totalLessonsCount,
    labCompleted,
    examBestScore,
    examPassed,
    percentComplete,
    certificateEarned,
  };
}

export interface ExamGradingResult {
  totalQuestions: number;
  correctCount: number;
  scorePercent: number;
  passed: boolean;
  perQuestionResults: {
    questionId: string;
    selectedIndex: number | null;
    correctIndex: number;
    isCorrect: boolean;
  }[];
}

export function gradeExam(
  questions: ExamQuestion[],
  selectedAnswers: Record<string, number>
): ExamGradingResult {
  const perQuestionResults = questions.map((q) => {
    const selected = selectedAnswers[q.id];
    const selectedIndex = typeof selected === 'number' ? selected : null;
    const isCorrect = selectedIndex === q.correctIndex;
    return {
      questionId: q.id,
      selectedIndex,
      correctIndex: q.correctIndex,
      isCorrect,
    };
  });

  const correctCount = perQuestionResults.filter((r) => r.isCorrect).length;
  const totalQuestions = questions.length;
  const scorePercent =
    totalQuestions > 0 ? Math.round((correctCount / totalQuestions) * 100) : 0;

  return {
    totalQuestions,
    correctCount,
    scorePercent,
    passed: scorePercent >= 80,
    perQuestionResults,
  };
}

export function computeSkillPathProgress(
  path: SkillPath,
  courses: Course[],
  progress: LearningProgressState
): { completedCourses: number; totalCourses: number; averagePercent: number } {
  const pathCourses = courses.filter((c) => path.courseIds.includes(c.id));
  if (pathCourses.length === 0) {
    return { completedCourses: 0, totalCourses: 0, averagePercent: 0 };
  }
  const summaries = pathCourses.map((c) => computeCourseCompletion(c, progress));
  const completedCourses = summaries.filter((s) => s.percentComplete === 100).length;
  const averagePercent = Math.round(
    summaries.reduce((acc, s) => acc + s.percentComplete, 0) / pathCourses.length
  );
  return {
    completedCourses,
    totalCourses: pathCourses.length,
    averagePercent,
  };
}
