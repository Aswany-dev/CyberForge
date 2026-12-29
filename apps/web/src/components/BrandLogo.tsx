import React from 'react';

export const BrandLogo: React.FC<{ size?: number }> = ({ size = 30 }) => (
  <svg width={size} height={size} viewBox="0 0 1024 1024" fill="none" aria-label="CyberForge emblem">
    <defs>
      <radialGradient id="cf-logo-bg" cx="50%" cy="32%" r="68%">
        <stop offset="0%" stopColor="#142638" />
        <stop offset="55%" stopColor="#0C1420" />
        <stop offset="100%" stopColor="#070B11" />
      </radialGradient>
      <linearGradient id="cf-logo-shield" x1="256" y1="184" x2="768" y2="836" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#00E8B3" />
        <stop offset="52%" stopColor="#00C49A" />
        <stop offset="100%" stopColor="#22B8FF" />
      </linearGradient>
    </defs>
    <rect x="88" y="88" width="848" height="848" rx="196" fill="url(#cf-logo-bg)" stroke="#23415C" strokeWidth="22" />
    <path
      d="M512 184L766 286V492C766 648 656 768 512 838C368 768 258 648 258 492V286L512 184Z"
      fill="rgba(0,214,163,0.14)"
      stroke="url(#cf-logo-shield)"
      strokeWidth="36"
      strokeLinejoin="round"
    />
    <line x1="512" y1="312" x2="394" y2="418" stroke="#22B8FF" strokeWidth="14" strokeOpacity="0.45" strokeLinecap="round" />
    <line x1="512" y1="312" x2="630" y2="418" stroke="#22B8FF" strokeWidth="14" strokeOpacity="0.45" strokeLinecap="round" />
    <circle cx="512" cy="312" r="24" fill="#0C1726" stroke="#00E8B3" strokeWidth="14" />
    <circle cx="630" cy="418" r="19" fill="#0C1726" stroke="#22B8FF" strokeWidth="12" />
    <path
      d="M394 418L498 514L394 610"
      stroke="#00E8B3"
      strokeWidth="58"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
    <path
      d="M524 610H656"
      stroke="#22B8FF"
      strokeWidth="58"
      strokeLinecap="round"
    />
  </svg>
);
