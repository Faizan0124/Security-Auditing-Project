import React, { useState } from 'react';
import { Box, Text, useInput } from 'ink';
import { CodeFinding } from '../engines/sast-sql.js';
import { exec } from 'child_process';
import * as fs from 'fs';

interface DashboardProps {
  findings: CodeFinding[];
  duration: number;
}

export function Dashboard({ findings, duration }: DashboardProps) {
  const [selectedIndex, setSelectedIndex] = useState(0);

  useInput((input, key) => {
    if (key.upArrow) {
      setSelectedIndex((prev) => Math.max(0, prev - 1));
    }
    if (key.downArrow) {
      setSelectedIndex((prev) => Math.min(findings.length - 1, prev + 1));
    }
    
    const current = findings[selectedIndex];
    if (!current) return;

    if (input.toLowerCase() === 'o') {
      // Open in VS Code
      exec(`code -g "${current.filePath}:${current.line}:${current.column}"`);
    }

    if (input.toLowerCase() === 'f' && current.patchText) {
      // Auto-fix
      try {
        const fileContent = fs.readFileSync(current.filePath, 'utf-8');
        const lines = fileContent.split('\n');
        const targetLine = lines[current.line - 1];
        
        const indentationMatch = targetLine.match(/^(\s*)/);
        const indentation = indentationMatch ? indentationMatch[1] : '';
        
        lines[current.line - 1] = `${indentation}${current.patchText}`;
        fs.writeFileSync(current.filePath, lines.join('\n'), 'utf-8');
        // Refresh or just acknowledge (in a real robust app we'd trigger a state re-scan)
      } catch (e) {}
    }
  });

  if (findings.length === 0) {
    return (
      <Box padding={1}>
        <Text color="green" bold>✅ No vulnerabilities detected! (Scan took {duration}ms)</Text>
      </Box>
    );
  }

  const selectedFinding = findings[selectedIndex];

  return (
    <Box flexDirection="column" padding={1}>
      <Box marginBottom={1}>
        <Text color="blueBright" bold>
          🛡️ Ops Ledger Security Dashboard ({findings.length} findings | {duration}ms)
        </Text>
      </Box>

      <Box flexDirection="row">
        {/* Sidebar / List */}
        <Box flexDirection="column" width="40%" borderStyle="single" padding={1} marginRight={1}>
          {findings.map((finding, idx) => {
            const isSelected = idx === selectedIndex;
            let color = 'white';
            if (finding.severity === 'CRITICAL') color = 'redBright';
            else if (finding.severity === 'HIGH') color = 'red';
            else if (finding.severity === 'MEDIUM') color = 'yellow';
            else color = 'blue';

            return (
              <Text key={idx} color={color} bold={isSelected} inverse={isSelected}>
                {isSelected ? '> ' : '  '}
                [{finding.severity}] {finding.ruleId}
              </Text>
            );
          })}
        </Box>

        {/* Detail Panel */}
        {selectedFinding && (
          <Box flexDirection="column" width="60%" borderStyle="single" padding={1}>
            <Text bold color="white">{selectedFinding.title}</Text>
            <Text color="gray">
              {selectedFinding.filePath}:{selectedFinding.line}
            </Text>
            
            <Box marginY={1} flexDirection="column">
              <Text bold color="red">- {selectedFinding.codeSnippet}</Text>
              {selectedFinding.patchText && (
                <Text bold color="green">+ {selectedFinding.patchText}</Text>
              )}
            </Box>

            <Text color="yellowBright">Fix: {selectedFinding.remediation}</Text>
          </Box>
        )}
      </Box>

      <Box marginTop={1}>
        <Text color="gray">
          Press <Text bold color="white">↑/↓</Text> to navigate | 
          Press <Text bold color="white">O</Text> to open in VS Code | 
          {selectedFinding?.patchText && <Text> Press <Text bold color="green">F</Text> to quick-fix | </Text>}
          Press <Text bold color="white">Ctrl+C</Text> to exit
        </Text>
      </Box>
    </Box>
  );
}
