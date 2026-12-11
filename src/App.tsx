import { useEffect, useState } from 'react';
import { onAuthStateChanged, User } from 'firebase/auth';
import { ALL_COURSES, SKILL_PATHS, getCourseById } from './data/curriculumIndex';
import { getAllMatrixModules } from './data/moduleMatrix';
import {
  ActiveView,
  LabType,
  LearningProgressState,
  StudyNote,
} from './types/curriculum';
import {
  auth,
  deleteStudyNote,
  loadUserNotes,
  loadUserProgress,
  saveStudyNote,
  saveUserProgress,
  signInWithGoogle,
  signOutUser,
  upsertUserProfile,
} from './firebase/client';
import { ErrorBoundary } from './components/ErrorBoundary';
import { Header } from './components/Header';
import { WelcomePage } from './components/WelcomePage';
import { CourseCatalog } from './components/CourseCatalog';
import { CourseWorkspace } from './components/CourseWorkspace';
import { LabsHub } from './components/LabsHub';
import { SkillPathsView } from './components/SkillPathsView';
import { AssessmentsView } from './components/AssessmentsView';
import { RemoteTerminalStudio } from './components/RemoteTerminalStudio';
import { CompanionDeviceMode } from './components/CompanionDeviceMode';

const STORAGE_PROGRESS_KEY = 'redline_academy_progress_v1';
const STORAGE_NOTES_KEY = 'redline_academy_notes_v1';
const STORAGE_MATRIX_KEY = 'redline_academy_matrix_v1';

const DEFAULT_PROGRESS: LearningProgressState = {
  completedLessons: [],
  completedLabs: [],
  examScores: {},
  activeCourseId: ALL_COURSES[0].id,
};

function readLocalProgress(): LearningProgressState {
  try {
    const raw = localStorage.getItem(STORAGE_PROGRESS_KEY);
    if (!raw) return DEFAULT_PROGRESS;
    const parsed = JSON.parse(raw);
    return {
      completedLessons: Array.isArray(parsed.completedLessons)
        ? parsed.completedLessons
        : [],
      completedLabs: Array.isArray(parsed.completedLabs) ? parsed.completedLabs : [],
      examScores:
        typeof parsed.examScores === 'object' && parsed.examScores
          ? parsed.examScores
          : {},
      activeCourseId:
        typeof parsed.activeCourseId === 'string'
          ? parsed.activeCourseId
          : ALL_COURSES[0].id,
    };
  } catch {
    return DEFAULT_PROGRESS;
  }
}

function readLocalNotes(): StudyNote[] {
  try {
    const raw = localStorage.getItem(STORAGE_NOTES_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function readLocalMatrixIds(): string[] {
  try {
    const raw = localStorage.getItem(STORAGE_MATRIX_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export default function App() {
  const [urlBootParams] = useState<{
    verify: string;
    sig: string;
    pair: string;
    token: string;
    autostart: boolean;
  }>(() => {
    try {
      const sp = new URLSearchParams(window.location.search);
      return {
        verify: sp.get('verify') || '',
        sig: sp.get('sig') || '',
        pair: sp.get('pair') || '',
        token: sp.get('token') || '',
        autostart: sp.get('autostart') === '1',
      };
    } catch {
      return { verify: '', sig: '', pair: '', token: '', autostart: false };
    }
  });

  const [companionPair, setCompanionPair] = useState<{ pairId: string; token: string } | null>(
    () =>
      urlBootParams.pair && urlBootParams.token
        ? { pairId: urlBootParams.pair, token: urlBootParams.token }
        : null
  );

  const [activeView, setActiveView] = useState<ActiveView>(() => {
    if (urlBootParams.pair && urlBootParams.token) return 'pair';
    if (urlBootParams.verify) return 'assessments';
    if (urlBootParams.autostart) return 'catalog';
    return 'welcome';
  });
  const [selectedCourseId, setSelectedCourseId] = useState<string>(ALL_COURSES[0].id);
  const [selectedLabId, setSelectedLabId] = useState<LabType>('pcap-hunter');
  const [labsInitialSection, setLabsInitialSection] = useState<'sandboxes' | 'intel'>('sandboxes');
  const [assessmentCourseId, setAssessmentCourseId] = useState<string>(ALL_COURSES[0].id);

  const [rangeHostId, setRangeHostId] = useState<string>('corp-web-01');
  const [rangeInitialCmd, setRangeInitialCmd] = useState<string>('');
  const [rangeInitialMode, setRangeInitialMode] = useState<'remote' | 'compiler' | 'device-bridge'>('remote');
  const [remoteFlagsCaptured, setRemoteFlagsCaptured] = useState<number>(0);
  const totalMatrixCount = getAllMatrixModules().length;

  const [progress, setProgress] = useState<LearningProgressState>(readLocalProgress);
  const [notes, setNotes] = useState<StudyNote[]>(readLocalNotes);
  const [completedMatrixIds, setCompletedMatrixIds] = useState<string[]>(readLocalMatrixIds);

  const [user, setUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [authBusy, setAuthBusy] = useState(false);

  // Sync Firebase Auth and load user cloud state when signed in
  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, async (firebaseUser) => {
      setUser(firebaseUser);
      setAuthReady(true);
      if (firebaseUser) {
        try {
          await upsertUserProfile(firebaseUser);
          const [cloudProgress, cloudNotes] = await Promise.all([
            loadUserProgress(firebaseUser.uid),
            loadUserNotes(firebaseUser.uid),
          ]);
          if (cloudProgress) {
            setProgress((prev) => {
              const merged: LearningProgressState = {
                completedLessons: Array.from(
                  new Set([
                    ...prev.completedLessons,
                    ...cloudProgress.completedLessons,
                  ])
                ),
                completedLabs: Array.from(
                  new Set([...prev.completedLabs, ...cloudProgress.completedLabs])
                ),
                examScores: { ...prev.examScores, ...cloudProgress.examScores },
                activeCourseId:
                  cloudProgress.activeCourseId || prev.activeCourseId,
              };
              localStorage.setItem(STORAGE_PROGRESS_KEY, JSON.stringify(merged));
              return merged;
            });
          } else {
            await saveUserProgress(firebaseUser.uid, readLocalProgress());
          }
          if (cloudNotes.length > 0) {
            setNotes(cloudNotes);
            localStorage.setItem(STORAGE_NOTES_KEY, JSON.stringify(cloudNotes));
          }
        } catch (err) {
          console.error('Cloud sync initialization error:', err);
        }
      }
    });
    return () => unsubscribe();
  }, []);

  const persistProgress = (next: LearningProgressState) => {
    setProgress(next);
    localStorage.setItem(STORAGE_PROGRESS_KEY, JSON.stringify(next));
    if (authReady && user) {
      void saveUserProgress(user.uid, next);
    }
  };

  const handleToggleLessonComplete = (lessonId: string) => {
    const exists = progress.completedLessons.includes(lessonId);
    const nextLessons = exists
      ? progress.completedLessons.filter((id) => id !== lessonId)
      : [...progress.completedLessons, lessonId];
    persistProgress({
      ...progress,
      completedLessons: nextLessons,
      activeCourseId: selectedCourseId,
    });
  };

  const handleToggleMatrixModule = (moduleId: string) => {
    setCompletedMatrixIds((prev) => {
      const next = prev.includes(moduleId)
        ? prev.filter((id) => id !== moduleId)
        : [...prev, moduleId];
      localStorage.setItem(STORAGE_MATRIX_KEY, JSON.stringify(next));
      return next;
    });
  };

  const handleMarkLabPassed = (labId: LabType) => {
    if (progress.completedLabs.includes(labId)) return;
    persistProgress({
      ...progress,
      completedLabs: [...progress.completedLabs, labId],
    });
  };

  const handleRecordExamScore = (courseId: string, scorePercent: number) => {
    const prevBest = progress.examScores[courseId] ?? 0;
    const best = Math.max(prevBest, scorePercent);
    persistProgress({
      ...progress,
      examScores: { ...progress.examScores, [courseId]: best },
    });
  };

  const handleSaveNote = (
    courseId: string,
    lessonId: string,
    content: string,
    existingId?: string
  ) => {
    const noteId = existingId || `${courseId}_${lessonId}`;
    const updatedNote: StudyNote = {
      id: noteId,
      courseId,
      lessonId,
      content,
      updatedAt: new Date().toISOString(),
    };
    const nextNotes = [
      ...notes.filter((n) => n.id !== noteId),
      updatedNote,
    ];
    setNotes(nextNotes);
    localStorage.setItem(STORAGE_NOTES_KEY, JSON.stringify(nextNotes));
    if (authReady && user) {
      void saveStudyNote(user.uid, courseId, lessonId, content, noteId);
    }
  };

  const handleDeleteNote = (noteId: string) => {
    const nextNotes = notes.filter((n) => n.id !== noteId);
    setNotes(nextNotes);
    localStorage.setItem(STORAGE_NOTES_KEY, JSON.stringify(nextNotes));
    if (authReady && user) {
      void deleteStudyNote(user.uid, noteId);
    }
  };

  const handleSelectCourse = (courseId: string) => {
    setSelectedCourseId(courseId);
    setActiveView('course');
    persistProgress({ ...progress, activeCourseId: courseId });
    window.scrollTo(0, 0);
  };

  const handleLaunchLab = (labId: LabType) => {
    setSelectedLabId(labId);
    setLabsInitialSection('sandboxes');
    setActiveView('labs');
    window.scrollTo(0, 0);
  };

  const handleOpenLabsSection = (section: 'sandboxes' | 'intel' = 'sandboxes') => {
    setLabsInitialSection(section);
    setActiveView('labs');
    window.scrollTo(0, 0);
  };

  const handleLaunchExam = (courseId: string) => {
    setAssessmentCourseId(courseId);
    setActiveView('assessments');
    window.scrollTo(0, 0);
  };

  const handleOpenRange = (
    hostId?: string,
    initialCommand?: string,
    mode: 'remote' | 'compiler' | 'device-bridge' = 'remote'
  ) => {
    if (hostId) setRangeHostId(hostId);
    if (typeof initialCommand === 'string') setRangeInitialCmd(initialCommand);
    setRangeInitialMode(mode);
    setActiveView('range');
    window.scrollTo(0, 0);
  };

  const handleSignIn = async () => {
    setAuthBusy(true);
    try {
      await signInWithGoogle();
    } catch (err) {
      console.error('Sign-in failed:', err);
    } finally {
      setAuthBusy(false);
    }
  };

  const handleSignOut = async () => {
    setAuthBusy(true);
    try {
      await signOutUser();
    } finally {
      setAuthBusy(false);
    }
  };

  const activeCourse = getCourseById(selectedCourseId) || ALL_COURSES[0];

  if (activeView === 'pair' && companionPair) {
    return (
      <ErrorBoundary>
        <CompanionDeviceMode
          pairId={companionPair.pairId}
          token={companionPair.token}
          onExitCompanion={() => {
            setCompanionPair(null);
            setActiveView('range');
            setRangeInitialMode('device-bridge');
          }}
        />
      </ErrorBoundary>
    );
  }

  return (
    <ErrorBoundary>
      <div className="min-h-screen flex flex-col bg-[#FAFAFA] text-[#09090B]">
        <Header
          activeView={activeView}
          onNavigate={(view) => {
            if (view === 'labs') setLabsInitialSection('sandboxes');
            if (view === 'range') setRangeInitialMode('remote');
            setActiveView(view);
            window.scrollTo(0, 0);
          }}
          userEmail={user?.email || null}
          userName={user?.displayName || null}
          onSignIn={() => void handleSignIn()}
          onSignOut={() => void handleSignOut()}
          authBusy={authBusy}
        />

        <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8">
          {activeView === 'welcome' && (
            <WelcomePage
              courses={ALL_COURSES}
              totalMatrixCount={totalMatrixCount}
              progress={progress}
              remoteFlagsCaptured={remoteFlagsCaptured}
              onEnterCatalog={() => {
                setActiveView('catalog');
                window.scrollTo(0, 0);
              }}
              onSelectCourse={handleSelectCourse}
              onOpenRange={(mode) => handleOpenRange(undefined, undefined, mode || 'remote')}
              onOpenLabs={(section) => handleOpenLabsSection(section || 'sandboxes')}
              onOpenPaths={() => {
                setActiveView('paths');
                window.scrollTo(0, 0);
              }}
              onOpenAssessments={() => {
                setActiveView('assessments');
                window.scrollTo(0, 0);
              }}
            />
          )}

          {activeView === 'catalog' && (
            <CourseCatalog
              courses={ALL_COURSES}
              progress={progress}
              completedMatrixIds={completedMatrixIds}
              remoteFlagsCaptured={remoteFlagsCaptured}
              onSelectCourse={handleSelectCourse}
              onOpenLabs={() => handleOpenLabsSection('sandboxes')}
              onOpenRange={(hostId, cmd) => handleOpenRange(hostId, cmd, 'remote')}
              onOpenWelcome={() => {
                setActiveView('welcome');
                window.scrollTo(0, 0);
              }}
              onOpenDeviceBridge={() => handleOpenRange(undefined, undefined, 'device-bridge')}
              onOpenThreatIntel={() => handleOpenLabsSection('intel')}
              onToggleMatrixModule={handleToggleMatrixModule}
            />
          )}

          {activeView === 'course' && (
            <CourseWorkspace
              course={activeCourse}
              progress={progress}
              notes={notes}
              onBackToCatalog={() => setActiveView('catalog')}
              onToggleLessonComplete={handleToggleLessonComplete}
              onSaveNote={handleSaveNote}
              onDeleteNote={handleDeleteNote}
              onLaunchLab={handleLaunchLab}
              onLaunchExam={handleLaunchExam}
            />
          )}

          {activeView === 'range' && (
            <RemoteTerminalStudio
              initialHostId={rangeHostId}
              initialCommand={rangeInitialCmd}
              initialMode={rangeInitialMode}
              onFlagCaptured={setRemoteFlagsCaptured}
              onLaunchLocalPairView={(pid, tok) => {
                setCompanionPair({ pairId: pid, token: tok });
                setActiveView('pair');
              }}
            />
          )}

          {activeView === 'labs' && (
            <LabsHub
              key={labsInitialSection}
              courses={ALL_COURSES}
              selectedLabId={selectedLabId}
              initialSection={labsInitialSection}
              progress={progress}
              onSelectLab={setSelectedLabId}
              onMarkLabPassed={handleMarkLabPassed}
              onOpenCourse={handleSelectCourse}
              onOpenRange={() => handleOpenRange()}
            />
          )}

          {activeView === 'paths' && (
            <SkillPathsView
              paths={SKILL_PATHS}
              courses={ALL_COURSES}
              progress={progress}
              onSelectCourse={handleSelectCourse}
            />
          )}

          {activeView === 'assessments' && (
            <AssessmentsView
              courses={ALL_COURSES}
              paths={SKILL_PATHS}
              initialCourseId={assessmentCourseId}
              initialVerifyQuery={urlBootParams.verify}
              initialVerifySignature={urlBootParams.sig}
              progress={progress}
              learnerName={user?.displayName || user?.email || null}
              onRecordExamScore={handleRecordExamScore}
              onOpenCourse={handleSelectCourse}
              onOpenLab={handleLaunchLab}
            />
          )}
        </main>

        <footer className="border-t border-zinc-200 bg-white mt-12">
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-6 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-zinc-500">
            <p className="font-medium text-zinc-700">
              Redline Academy · Comprehensive Cybersecurity Engineering Curriculum
            </p>
            <div className="flex items-center gap-5">
              <button
                type="button"
                onClick={() => setActiveView('catalog')}
                className="hover:text-[#09090B] transition-colors"
              >
                Catalog
              </button>
              <button
                type="button"
                onClick={() => setActiveView('range')}
                className="hover:text-[#09090B] transition-colors"
              >
                Remote Range
              </button>
              <button
                type="button"
                onClick={() => setActiveView('labs')}
                className="hover:text-[#09090B] transition-colors"
              >
                Labs
              </button>
              <button
                type="button"
                onClick={() => setActiveView('paths')}
                className="hover:text-[#09090B] transition-colors"
              >
                Skill Paths
              </button>
              <button
                type="button"
                onClick={() => setActiveView('assessments')}
                className="hover:text-[#09090B] transition-colors"
              >
                Assessments
              </button>
            </div>
          </div>
        </footer>
      </div>
    </ErrorBoundary>
  );
}
