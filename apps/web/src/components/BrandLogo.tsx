import React from 'react';

export const BrandLogo: React.FC<{ size?: number }> = ({ size = 30 }) => (
  <svg width={size} height={size} viewBox="0 0 1024 1024" fill="none" aria-label="CyberForge emblem">
    <defs>
      <radialGradient id="cf-logo-bg" cx="50%" cy="28%" r="76%">
        <stop offset="0%" stopColor="#132A3E" />
        <stop offset="48%" stopColor="#0B1522" />
        <stop offset="100%" stopColor="#060A10" />
      </radialGradient>
      <linearGradient id="cf-logo-frame" x1="120" y1="88" x2="904" y2="936" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#00E8B3" stopOpacity="0.72" />
        <stop offset="42%" stopColor="#1E415E" stopOpacity="0.9" />
        <stop offset="100%" stopColor="#22B8FF" stopOpacity="0.78" />
      </linearGradient>
      <linearGradient id="cf-logo-shield" x1="256" y1="168" x2="768" y2="852" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#00F2BD" />
        <stop offset="50%" stopColor="#00C49A" />
        <stop offset="100%" stopColor="#22B8FF" />
      </linearGradient>
    </defs>
    <rect x="72" y="72" width="880" height="880" rx="208" fill="url(#cf-logo-bg)" stroke="url(#cf-logo-frame)" strokeWidth="20" />
    <path
      d="M512 174L774 274V496C774 664 660 784 512 854C364 784 250 664 250 496V274L512 174Z"
      fill="rgba(0,232,179,0.14)"
      stroke="url(#cf-logo-shield)"
      strokeWidth="36"
      strokeLinejoin="round"
    />
    <circle cx="512" cy="296" r="20" fill="#08121D" stroke="#00F2BD" strokeWidth="12" />
    <path
      d="M388 418L498 514L388 610"
      stroke="#00F2BD"
      strokeWidth="62"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
    <path
      d="M524 610H646"
      stroke="#22B8FF"
      strokeWidth="62"
      strokeLinecap="round"
    />
  </svg>
);
