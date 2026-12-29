import React from 'react';

export const BrandLogo: React.FC<{ size?: number }> = ({ size = 30 }) => (
  <svg width={size} height={size} viewBox="0 0 36 36" fill="none" aria-label="CyberForge emblem">
    <path
      d="M18 3L31 9.5V18.5C31 25.8 25.5 31.1 18 33.5C10.5 31.1 5 25.8 5 18.5V9.5L18 3Z"
      fill="rgba(0,214,163,0.14)"
      stroke="#00D6A3"
      strokeWidth="2"
    />
    <path
      d="M12.5 14L17 18L12.5 22"
      stroke="#00D6A3"
      strokeWidth="2.3"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
    <path
      d="M18.5 22H24"
      stroke="#4388FF"
      strokeWidth="2.3"
      strokeLinecap="round"
    />
  </svg>
);
