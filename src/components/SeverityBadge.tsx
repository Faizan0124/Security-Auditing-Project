import React from 'react';
import { Severity } from '@/lib/types';

interface SeverityBadgeProps {
  severity: Severity;
}

const SEVERITY_STYLES: Record<Severity, { bg: string; text: string; border: string }> = {
  CRITICAL: {
    bg: 'bg-red-500/10',
    text: 'text-red-400',
    border: 'border-red-500/20'
  },
  HIGH: {
    bg: 'bg-orange-500/10',
    text: 'text-orange-400',
    border: 'border-orange-500/20'
  },
  MEDIUM: {
    bg: 'bg-amber-500/10',
    text: 'text-amber-400',
    border: 'border-amber-500/20'
  },
  LOW: {
    bg: 'bg-blue-500/10',
    text: 'text-blue-400',
    border: 'border-blue-500/20'
  },
  INFO: {
    bg: 'bg-zinc-500/10',
    text: 'text-zinc-400',
    border: 'border-zinc-500/20'
  }
};

export const SeverityBadge: React.FC<SeverityBadgeProps> = ({ severity }) => {
  const styles = SEVERITY_STYLES[severity] || SEVERITY_STYLES.INFO;

  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold tracking-wide border ${styles.bg} ${styles.text} ${styles.border}`}
    >
      {severity}
    </span>
  );
};
