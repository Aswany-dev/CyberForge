import React from 'react';
import ReactDOM from 'react-dom/client';
import './styles/tokens.css';
import './styles/global.css';
import './styles/components.css';
import { CyberForgeProvider } from './context/CyberForgeContext';
import { App } from './App';

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <CyberForgeProvider>
      <App />
    </CyberForgeProvider>
  </React.StrictMode>
);
