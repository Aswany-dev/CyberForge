import React, { useState } from 'react';
import { CheckCircle2, Wrench } from 'lucide-react';
import { useCyberForge } from '../context/CyberForgeContext';
import { AcademyDiagram } from '../components/AcademyDiagram';
import { KaliTerminal } from '../components/KaliTerminal';
import { api } from '../api';

export const AcademyPage: React.FC = () => {
  const { data, activeLessonId, setActiveLessonId, applyPayload, notify, openInWorkspace, setActiveMissionId, setActivePage } = useCyberForge();
  const [viewMode, setViewMode] = useState<'curriculum' | 'tools'>('curriculum');
  const [selectedToolId, setSelectedToolId] = useState('tool-nmap');
  const [answers, setAnswers] = useState<Record<string, number>>({});
  const [quizFeedback, setQuizFeedback] = useState<string>('');

  if (!data) return null;
  const { catalogs, state } = data;
  const allLessons = catalogs.curriculum.flatMap((lvl) => lvl.lessons);
  const currentLesson = allLessons.find((l) => l.id === activeLessonId) ?? allLessons[0];
  const lp = state.progression.lessonProgress[currentLesson.id];
  const currentTool = catalogs.tools.find((t) => t.id === selectedToolId) ?? catalogs.tools[0];

  const handleQuizSubmit = async () => {
    const res = await api.submitQuiz(currentLesson.id, answers);
    applyPayload(res);
    setQuizFeedback(
      res.result.passed
        ? `Passed ${res.result.correctCount}/${res.result.total}! ${res.result.completed ? 'Lesson completed!' : 'Complete the command exercise below to finish the lesson.'}`
        : `Scored ${res.result.correctCount}/${res.result.total}. Review explanations and try again.`
    );
  };

  return (
    <div className="page-scroll">
      <div className="stack" style={{ gap: 16, maxWidth: 1360, margin: '0 auto' }}>
        <div className="row-between">
          <div>
            <h1>Learning Academy</h1>
            <p>8 structured cybersecurity levels plus a dedicated Kali Linux Tools library with embedded interactive practice.</p>
          </div>
          <div className="row">
            <button className={`btn ${viewMode === 'curriculum' ? 'btn-primary' : ''}`} onClick={() => setViewMode('curriculum')}>
              8-Level Curriculum
            </button>
            <button className={`btn ${viewMode === 'tools' ? 'btn-primary' : ''}`} onClick={() => setViewMode('tools')}>
              <Wrench size={14} /> Kali Tools Library ({catalogs.tools.length})
            </button>
          </div>
        </div>

        {viewMode === 'curriculum' ? (
          <div style={{ display: 'grid', gridTemplateColumns: '300px minmax(0, 1fr)', gap: 16, alignItems: 'start' }}>
            <div className="card stack" style={{ position: 'sticky', top: 0, maxHeight: 'calc(100vh - 120px)', overflowY: 'auto', padding: 12 }}>
              {catalogs.curriculum.map((lvl) => (
                <div key={lvl.number} className="stack" style={{ gap: 4 }}>
                  <div style={{ fontSize: '0.73rem', fontWeight: 700, color: 'var(--accent-primary)', textTransform: 'uppercase', marginTop: 4 }}>
                    Level {lvl.number}: {lvl.title}
                  </div>
                  {lvl.lessons.map((lesson) => {
                    const done = state.progression.lessonProgress[lesson.id]?.completed;
                    const active = lesson.id === currentLesson.id;
                    return (
                      <button
                        key={lesson.id}
                        className={`nav-item ${active ? 'active' : ''}`}
                        style={{ padding: '7px 10px', fontSize: '0.82rem' }}
                        onClick={() => {
                          setActiveLessonId(lesson.id);
                          setAnswers({});
                          setQuizFeedback('');
                        }}
                      >
                        {done && <CheckCircle2 size={14} color="var(--accent-primary)" />}
                        <span className="truncate">{lesson.title}</span>
                      </button>
                    );
                  })}
                </div>
              ))}
            </div>

            <div className="stack" style={{ gap: 16 }}>
              <div className="card stack" style={{ gap: 14 }}>
                <div className="row-between">
                  <div>
                    <span className="badge badge-info">Level {currentLesson.levelNumber} • {currentLesson.durationMinutes} min • +{currentLesson.xpReward} XP</span>
                    <h2 style={{ marginTop: 6 }}>{currentLesson.title}</h2>
                    <p>{currentLesson.summary}</p>
                  </div>
                  {lp?.completed ? (
                    <span className="badge badge-accent"><CheckCircle2 size={13} /> Completed</span>
                  ) : (
                    <button
                      className="btn btn-sm"
                      onClick={async () => {
                        const updated = await api.completeLesson(currentLesson.id);
                        applyPayload(updated);
                        notify(`Marked "${currentLesson.title}" complete (+${currentLesson.xpReward} XP).`);
                      }}
                    >
                      Mark Complete
                    </button>
                  )}
                </div>

                {currentLesson.sections.map((sec) => (
                  <div key={sec.heading} className="stack" style={{ gap: 6 }}>
                    <h3>{sec.heading}</h3>
                    <p style={{ fontSize: '0.9rem', lineHeight: 1.65 }}>{sec.body}</p>
                    {sec.codeBlock && <div className="code-block">{sec.codeBlock}</div>}
                  </div>
                ))}

                {currentLesson.diagram && <AcademyDiagram spec={currentLesson.diagram} />}
              </div>

              {/* Embedded Interactive Terminal Exercise */}
              <div className="card stack" style={{ gap: 10 }}>
                <div className="row-between">
                  <div>
                    <h3>Interactive Command Exercise</h3>
                    <p style={{ fontSize: '0.84rem' }}>{currentLesson.exercise.prompt}</p>
                  </div>
                  {lp?.exercisePassed ? (
                    <span className="badge badge-accent"><CheckCircle2 size={12} /> Exercise Passed</span>
                  ) : (
                    <span className="badge badge-warning">Pending</span>
                  )}
                </div>
                <div style={{ height: 260 }}>
                  <KaliTerminal
                    compact
                    suggestedCommand={currentLesson.exercise.suggestedCommand}
                    onCommandExecuted={() => {
                      const updated = state.progression.lessonProgress[currentLesson.id];
                      if (updated?.exercisePassed) notify('Exercise verified!');
                    }}
                  />
                </div>
              </div>

              {/* Knowledge Check Quiz */}
              <div className="card stack" style={{ gap: 12 }}>
                <div className="row-between">
                  <h3>Knowledge Check</h3>
                  {lp?.quizPassed && <span className="badge badge-accent">Quiz Passed</span>}
                </div>
                {currentLesson.quiz.map((q, qi) => (
                  <div key={q.id} className="card-elevated stack" style={{ gap: 8 }}>
                    <div style={{ fontWeight: 600, fontSize: '0.88rem' }}>{qi + 1}. {q.question}</div>
                    <div className="grid-2" style={{ gap: 8 }}>
                      {q.options.map((opt, oi) => (
                        <button
                          key={opt}
                          type="button"
                          className={`btn btn-sm ${answers[q.id] === oi ? 'btn-primary' : ''}`}
                          style={{ justifyContent: 'flex-start' }}
                          onClick={() => setAnswers((prev) => ({ ...prev, [q.id]: oi }))}
                        >
                          {opt}
                        </button>
                      ))}
                    </div>
                  </div>
                ))}
                <div className="row-between">
                  <button className="btn btn-primary" onClick={() => void handleQuizSubmit()}>Check Answers</button>
                  {currentLesson.linkedMissionId && (
                    <button
                      className="btn btn-secondary"
                      onClick={() => {
                        setActiveMissionId(currentLesson.linkedMissionId!);
                        setActivePage('missions');
                      }}
                    >
                      Open Linked Mission
                    </button>
                  )}
                </div>
                {quizFeedback && <div className="badge badge-info" style={{ padding: '6px 12px', textTransform: 'none' }}>{quizFeedback}</div>}
              </div>
            </div>
          </div>
        ) : (
          <div style={{ display: 'grid', gridTemplateColumns: '280px minmax(0, 1fr)', gap: 16, alignItems: 'start' }}>
            <div className="card stack" style={{ padding: 10 }}>
              {catalogs.tools.map((t) => (
                <button
                  key={t.id}
                  className={`nav-item ${t.id === currentTool.id ? 'active' : ''}`}
                  onClick={() => setSelectedToolId(t.id)}
                >
                  <div>
                    <div style={{ fontWeight: 600 }}>{t.name}</div>
                    <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>{t.category}</div>
                  </div>
                </button>
              ))}
            </div>
            <div className="card stack" style={{ gap: 14 }}>
              <div className="row-between">
                <div>
                  <span className="badge badge-info">{currentTool.category}</span>
                  <h2 style={{ marginTop: 6 }}>{currentTool.name} (<code style={{ color: 'var(--accent-primary)' }}>{currentTool.command}</code>)</h2>
                  <p>{currentTool.purpose}</p>
                </div>
                <button
                  className="btn btn-primary"
                  onClick={() => void openInWorkspace('kali-network', currentTool.sampleEnvId)}
                >
                  Try in Workspace
                </button>
              </div>
              <p style={{ fontSize: '0.88rem' }}>{currentTool.introduction}</p>
              <div>
                <div className="stat-label" style={{ marginBottom: 4 }}>Syntax</div>
                <div className="code-block">{currentTool.syntax}</div>
              </div>
              <div className="grid-2">
                <div className="card-elevated stack" style={{ gap: 6 }}>
                  <div className="stat-label">Arguments</div>
                  {currentTool.arguments.map((a) => (
                    <div key={a.flag} style={{ fontSize: '0.82rem' }}>
                      <code style={{ color: 'var(--accent-primary)' }}>{a.flag}</code> — {a.description}
                    </div>
                  ))}
                </div>
                <div className="card-elevated stack" style={{ gap: 6 }}>
                  <div className="stat-label">Examples</div>
                  {currentTool.examples.map((ex) => (
                    <div key={ex.cmd} style={{ fontSize: '0.82rem' }}>
                      <code style={{ color: 'var(--accent-secondary)' }}>$ {ex.cmd}</code>
                      <div style={{ color: 'var(--text-muted)', fontSize: '0.76rem' }}>{ex.note}</div>
                    </div>
                  ))}
                </div>
              </div>
              <div className="grid-2">
                <div className="card-elevated">
                  <div className="stat-label" style={{ color: 'var(--color-warning)', marginBottom: 4 }}>Common Errors</div>
                  {currentTool.commonErrors.map((e) => <div key={e} style={{ fontSize: '0.82rem' }}>• {e}</div>)}
                </div>
                <div className="card-elevated">
                  <div className="stat-label" style={{ color: 'var(--accent-primary)', marginBottom: 4 }}>Defensive Considerations</div>
                  {currentTool.defensiveConsiderations.map((d) => <div key={d} style={{ fontSize: '0.82rem' }}>• {d}</div>)}
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
