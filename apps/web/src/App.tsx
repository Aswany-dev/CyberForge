import React from 'react';
import { Sidebar } from './components/Sidebar';
import { TopBar } from './components/TopBar';
import { MentorDrawer } from './components/MentorDrawer';
import { CommandRefModal } from './components/CommandRefModal';
import { useCyberForge } from './context/CyberForgeContext';
import { OverviewPage } from './pages/OverviewPage';
import { AcademyPage } from './pages/AcademyPage';
import { VirtualLabsPage } from './pages/VirtualLabsPage';
import { MissionsPage } from './pages/MissionsPage';
import { KaliWorkspacePage } from './pages/KaliWorkspacePage';
import { NetworkExplorerPage } from './pages/NetworkExplorerPage';
import { SocPage } from './pages/SocPage';
import { ForensicsPage } from './pages/ForensicsPage';
import { ProgressPage } from './pages/ProgressPage';
import { AchievementsPage } from './pages/AchievementsPage';
import { SettingsPage } from './pages/SettingsPage';

export const App: React.FC = () => {
  const { loading, error, activePage, toast, refresh } = useCyberForge();

  if (loading) {
    return (
      <div style={{ height: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', flexDirection: 'column', gap: 12 }}>
        <div style={{ fontFamily: 'var(--font-display)', fontSize: '1.3rem', fontWeight: 700, color: 'var(--accent-primary)' }}>
          CyberForge
        </div>
        <p>Initializing isolated cyber range...</p>
      </div>
    );
  }

  if (error) {
    return (
      <div style={{ height: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', flexDirection: 'column', gap: 12 }}>
        <h2>Connection Error</h2>
        <p>{error}</p>
        <button className="btn btn-primary" onClick={() => void refresh()}>Retry</button>
      </div>
    );
  }

  const renderPage = () => {
    switch (activePage) {
      case 'overview': return <OverviewPage />;
      case 'academy': return <AcademyPage />;
      case 'labs': return <VirtualLabsPage />;
      case 'missions': return <MissionsPage />;
      case 'workspace': return <KaliWorkspacePage />;
      case 'network': return <NetworkExplorerPage />;
      case 'soc': return <SocPage />;
      case 'forensics': return <ForensicsPage />;
      case 'progress': return <ProgressPage />;
      case 'achievements': return <AchievementsPage />;
      case 'settings': return <SettingsPage />;
    }
  };

  return (
    <div className="app-shell">
      <Sidebar />
      <div className="app-main">
        <TopBar />
        {renderPage()}
      </div>
      <MentorDrawer />
      <CommandRefModal />
      {toast && <div className="toast-bar" role="status">{toast}</div>}
    </div>
  );
};
