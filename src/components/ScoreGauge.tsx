import React from 'react';
import { getScoreGrade } from '@/lib/scoring';

interface ScoreGaugeProps {
  score: number;
}

export const ScoreGauge: React.FC<ScoreGaugeProps> = ({ score }) => {
  const { grade, label, colorClass } = getScoreGrade(score);

  // SVG circular gauge properties
  const radius = 68;
  const strokeWidth = 10;
  const normalizedRadius = radius - strokeWidth / 2;
  const circumference = normalizedRadius * 2 * Math.PI;
  const strokeDashoffset = circumference - (score / 100) * circumference;

  const getStrokeColor = (val: number) => {
    if (val >= 90) return '#10b981'; // emerald-500
    if (val >= 75) return '#3b82f6'; // blue-500
    if (val >= 60) return '#f59e0b'; // amber-500
    if (val >= 40) return '#f97316'; // orange-500
    return '#ef4444';                // red-500
  };

  return (
    <div className="flex flex-col items-center justify-center p-6 bg-zinc-900 border border-zinc-800 rounded-2xl shadow-xl">
      <div className="relative flex items-center justify-center">
        <svg height={radius * 2} width={radius * 2} className="rotate-[-90deg] transition-all duration-1000 ease-out">
          {/* Background circle track */}
          <circle
            stroke="#27272a"
            fill="transparent"
            strokeWidth={strokeWidth}
            r={normalizedRadius}
            cx={radius}
            cy={radius}
          />
          {/* Animated score indicator stroke */}
          <circle
            stroke={getStrokeColor(score)}
            fill="transparent"
            strokeWidth={strokeWidth}
            strokeDasharray={`${circumference} ${circumference}`}
            style={{ strokeDashoffset }}
            strokeLinecap="round"
            r={normalizedRadius}
            cx={radius}
            cy={radius}
          />
        </svg>

        <div className="absolute flex flex-col items-center justify-center">
          <span className="text-4xl font-extrabold text-white tracking-tight">{score}</span>
          <span className="text-xs font-medium text-zinc-400">/ 100</span>
        </div>
      </div>

      <div className="mt-4 text-center">
        <div className="text-lg font-bold tracking-tight text-white flex items-center justify-center gap-2">
          <span>Grade:</span>
          <span className={`text-xl ${colorClass}`}>{grade}</span>
        </div>
        <p className="text-xs font-medium text-zinc-400 mt-0.5">{label}</p>
      </div>
    </div>
  );
};
