#!/usr/bin/env node
/**
 * Zero-dependency interactive HTML visual report generator for owasp-2025-scan.
 * Usage: node render_report_html.mjs <input-report.md> [output-report.html]
 */

import fs from 'node:fs';
import path from 'node:path';

const OWASP_CATEGORIES = [
  {
    id: 'A01',
    fullId: 'A01:2025',
    title: 'Broken Access Control',
    shortTitle: 'Broken Access Control',
    url: 'https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/',
  },
  {
    id: 'A02',
    fullId: 'A02:2025',
    title: 'Security Misconfiguration',
    shortTitle: 'Security Misconfig',
    url: 'https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/',
  },
  {
    id: 'A03',
    fullId: 'A03:2025',
    title: 'Software Supply Chain Failures',
    shortTitle: 'Supply Chain',
    url: 'https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/',
  },
  {
    id: 'A04',
    fullId: 'A04:2025',
    title: 'Cryptographic Failures',
    shortTitle: 'Cryptographic Failures',
    url: 'https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/',
  },
  {
    id: 'A05',
    fullId: 'A05:2025',
    title: 'Injection',
    shortTitle: 'Injection',
    url: 'https://top10.owasp.org/2025/A05_2025-Injection/',
  },
  {
    id: 'A06',
    fullId: 'A06:2025',
    title: 'Insecure Design',
    shortTitle: 'Insecure Design',
    url: 'https://top10.owasp.org/2025/A06_2025-Insecure_Design/',
  },
  {
    id: 'A07',
    fullId: 'A07:2025',
    title: 'Authentication Failures',
    shortTitle: 'Auth Failures',
    url: 'https://top10.owasp.org/2025/A07_2025-Authentication_Failures/',
  },
  {
    id: 'A08',
    fullId: 'A08:2025',
    title: 'Software or Data Integrity Failures',
    shortTitle: 'Integrity Failures',
    url: 'https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/',
  },
  {
    id: 'A09',
    fullId: 'A09:2025',
    title: 'Security Logging & Alerting Failures',
    shortTitle: 'Logging & Alerting',
    url: 'https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/',
  },
  {
    id: 'A10',
    fullId: 'A10:2025',
    title: 'Mishandling of Exceptional Conditions',
    shortTitle: 'Exceptional Conditions',
    url: 'https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/',
  },
];

const OWASP_BY_ID = Object.fromEntries(OWASP_CATEGORIES.map((c) => [c.id, c]));

const CANONICAL_AREAS = [
  { id: 'client-web', label: 'Client Web' },
  { id: 'client-mobile', label: 'Client Mobile' },
  { id: 'backend-api', label: 'Backend API' },
  { id: 'database-storage', label: 'Database & Storage' },
  { id: 'auth-identity', label: 'Auth & Identity' },
  { id: 'infra-cicd', label: 'Infra & CI/CD' },
  { id: 'supply-chain-deps', label: 'Supply Chain & Deps' },
];

const EXPOSURE_TIERS = [
  'Production Runtime',
  'Build/CI Tooling',
  'Local Dev/Automation',
];

function stripEmDash(str) {
  return String(str ?? '').replace(/\u2014/g, ' - ');
}

function escapeHtml(str) {
  return stripEmDash(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sanitizeHttpUrl(raw) {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.href;
    }
  } catch {
    return null;
  }
  return null;
}

function getHowToPreventUrl(categoryId, sourceUrl) {
  const canonical = OWASP_BY_ID[categoryId];
  const candidate = sanitizeHttpUrl(sourceUrl) || (canonical ? canonical.url : null);
  if (!candidate) return 'https://top10.owasp.org/2025/';
  const base = candidate.split('#')[0].replace(/\/?$/, '/');
  return `${base}#how-to-prevent`;
}

function stripBackticks(str) {
  return String(str ?? '').trim().replace(/^`+|`+$/g, '').trim();
}

function stripAllBackticks(str) {
  return String(str ?? '').replace(/`/g, '').trim();
}

function splitTopLevelCommas(raw) {
  const text = String(raw ?? '').trim();
  if (!text || text === '-') return [];
  const items = [];
  let current = '';
  let inCode = false;
  let parenDepth = 0;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '`') {
      inCode = !inCode;
      current += ch;
    } else if (!inCode && ch === '(') {
      parenDepth++;
      current += ch;
    } else if (!inCode && ch === ')' && parenDepth > 0) {
      parenDepth--;
      current += ch;
    } else if (!inCode && parenDepth === 0 && ch === ',') {
      const trimmed = current.trim();
      if (trimmed) items.push(trimmed);
      current = '';
    } else {
      current += ch;
    }
  }
  const tail = current.trim();
  if (tail) items.push(tail);
  return items;
}

function formatCodeTokenWithBreaks(token) {
  return escapeHtml(token).replace(/,/g, ',<wbr>');
}

function renderBacklogTargetFiles(raw) {
  const items = splitTopLevelCommas(raw);
  if (!items.length) return '';
  return items
    .map((item) => {
      if (item.startsWith('`') && item.endsWith('`') && item.indexOf('`', 1) === item.length - 1) {
        const inner = item.slice(1, -1);
        return `<span class="backlog-file-chip"><code>${formatCodeTokenWithBreaks(inner)}</code></span>`;
      }
      return `<span class="backlog-file-chip">${renderInlineMarkdown(item)}</span>`;
    })
    .join('');
}

function renderGlobsChips(raw) {
  const items = splitTopLevelCommas(raw);
  if (!items.length) return '<span class="muted-note">None recorded</span>';
  return items
    .map((item) => {
      if (item.startsWith('`') && item.endsWith('`') && item.indexOf('`', 1) === item.length - 1) {
        return `<span class="glob-chip"><code>${formatCodeTokenWithBreaks(item.slice(1, -1))}</code></span>`;
      }
      return `<span class="glob-chip">${renderInlineMarkdown(item)}</span>`;
    })
    .join('');
}

function stripMarkdownWrapper(str) {
  return String(str ?? '')
    .trim()
    .replace(/^\*\*|\*\*$/g, '')
    .replace(/^`|`$/g, '')
    .trim();
}

function slugId(str) {
  return String(str ?? '')
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

/**
 * Safely convert inline markdown (links, bold, italic, inline code) to escaped HTML.
 */
function renderInlineMarkdown(raw) {
  const text = stripEmDash(raw);
  if (!text) return '';

  const tokens = [];
  let i = 0;

  while (i < text.length) {
    // Inline code `...`
    if (text[i] === '`') {
      const end = text.indexOf('`', i + 1);
      if (end !== -1) {
        tokens.push(`<code>${escapeHtml(text.slice(i + 1, end))}</code>`);
        i = end + 1;
        continue;
      }
    }

    // Markdown link [label](url)
    if (text[i] === '[') {
      const closeBracket = text.indexOf(']', i + 1);
      if (closeBracket !== -1 && text[closeBracket + 1] === '(') {
        const closeParen = text.indexOf(')', closeBracket + 2);
        if (closeParen !== -1) {
          const label = text.slice(i + 1, closeBracket);
          const href = sanitizeHttpUrl(text.slice(closeBracket + 2, closeParen));
          if (href) {
            tokens.push(
              `<a href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer">${escapeHtml(label)}</a>`
            );
          } else {
            tokens.push(escapeHtml(label));
          }
          i = closeParen + 1;
          continue;
        }
      }
    }

    // Bold **...**
    if (text[i] === '*' && text[i + 1] === '*') {
      const end = text.indexOf('**', i + 2);
      if (end !== -1) {
        tokens.push(`<strong>${renderInlineMarkdown(text.slice(i + 2, end))}</strong>`);
        i = end + 2;
        continue;
      }
    }

    // Bare URL https://... or http://...
    if (text.startsWith('https://', i) || text.startsWith('http://', i)) {
      const match = text.slice(i).match(/^https?:\/\/[^\s)<>`"',]+/);
      if (match) {
        const cleanUrl = match[0].replace(/[.;:]+$/, '');
        const trailing = match[0].slice(cleanUrl.length);
        const safe = sanitizeHttpUrl(cleanUrl);
        if (safe) {
          tokens.push(
            `<a href="${escapeHtml(safe)}" target="_blank" rel="noopener noreferrer">${escapeHtml(cleanUrl)}</a>${escapeHtml(trailing)}`
          );
          i += match[0].length;
          continue;
        }
      }
    }

    // Plain character accumulation until next special char
    let next = i + 1;
    while (
      next < text.length &&
      text[next] !== '`' &&
      text[next] !== '[' &&
      !(text[next] === '*' && text[next + 1] === '*') &&
      !text.startsWith('https://', next) &&
      !text.startsWith('http://', next)
    ) {
      next++;
    }
    tokens.push(escapeHtml(text.slice(i, next)));
    i = next;
  }

  return tokens.join('');
}

function splitMarkdownTableRow(line) {
  let trimmed = line.trim();
  if (trimmed.startsWith('|')) trimmed = trimmed.slice(1);
  if (trimmed.endsWith('|')) trimmed = trimmed.slice(0, -1);

  const cells = [];
  let current = '';
  let inCode = false;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (ch === '`') {
      inCode = !inCode;
      current += ch;
    } else if (ch === '\\' && trimmed[i + 1] === '|') {
      current += '|';
      i++;
    } else if (ch === '|' && !inCode) {
      cells.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  cells.push(current.trim());
  return cells;
}

function isTableSeparatorRow(line) {
  const cells = splitMarkdownTableRow(line);
  return cells.length > 0 && cells.every((c) => /^:?-{2,}:?$/.test(c));
}

function parseMarkdownTable(lines, startIndex) {
  const headers = splitMarkdownTableRow(lines[startIndex]);
  let idx = startIndex + 1;
  if (idx < lines.length && isTableSeparatorRow(lines[idx])) {
    idx++;
  }
  const rows = [];
  while (idx < lines.length && lines[idx].trim().startsWith('|')) {
    rows.push(splitMarkdownTableRow(lines[idx]));
    idx++;
  }
  return { headers, rows, nextIndex: idx };
}

/**
 * Extract file:line references from evidence text cleanly.
 */
function extractFileRefs(evidenceText) {
  const refs = new Set();
  const codeSpanRegex = /`([^`]+)`/g;
  let m;
  while ((m = codeSpanRegex.exec(evidenceText)) !== null) {
    const token = m[1].trim();
    if (
      /^[A-Za-z0-9_.*@()\[\]/-]+\.[A-Za-z0-9]+(?::\d+(?:[-,]\d+)*)?$/.test(token) ||
      /^(?:[A-Za-z0-9_.*@()\[\]-]+\/)+[A-Za-z0-9_.*@()\[\]-]*(?::\d+(?:[-,]\d+)*)?$/.test(token) ||
      /^\.[a-z0-9_.-]+(?::\d+(?:[-,]\d+)*)?$/i.test(token)
    ) {
      if (!token.startsWith('http://') && !token.startsWith('https://')) {
        refs.add(token);
      }
    }
  }
  return Array.from(refs).slice(0, 14);
}

/**
 * Expand question ID ranges like A06-Q06..Q10 or comma-separated lists.
 */
function expandQuestionIds(rawText, fallbackCategoryPrefix) {
  const results = new Set();
  const text = String(rawText ?? '');

  // Range: A06-Q06`..`Q10 or A06-Q06..Q10 or A06-Q06..A06-Q10
  const rangeRegex = /(`?)(A\d{2})-Q(\d{2})\1\s*\.\.\s*(`?)(?:(A\d{2})-)?Q(\d{2})\3/g;
  let rm;
  while ((rm = rangeRegex.exec(text)) !== null) {
    const prefix = rm[2];
    const start = parseInt(rm[3], 10);
    const end = parseInt(rm[5], 10);
    if (!Number.isNaN(start) && !Number.isNaN(end) && end >= start && end - start <= 30) {
      for (let n = start; n <= end; n++) {
        results.add(`${prefix}-Q${String(n).padStart(2, '0')}`);
      }
    }
  }

  // Individual A0x-Qnn IDs
  const singleRegex = /\b(A\d{2}-Q\d{2})\b/g;
  let sm;
  while ((sm = singleRegex.exec(text)) !== null) {
    results.add(sm[1]);
  }

  // Short Qnn if preceded by category context
  if (results.size === 0 && fallbackCategoryPrefix) {
    const shortRegex = /\bQ(\d{2})\b/g;
    let qm;
    while ((qm = shortRegex.exec(text)) !== null) {
      results.add(`${fallbackCategoryPrefix}-Q${qm[1]}`);
    }
  }

  return Array.from(results);
}

/**
 * Infer Exposure Tier when a v1.0 report omits explicit Exposure Tier tags.
 * Follows references/00-area-matrix.md Section 4 priority: Production Runtime > Build/CI Tooling > Local Dev/Automation.
 */
function inferExposureTier({ area, evidence, question, targetFiles }) {
  const haystack = `${evidence || ''} ${question || ''} ${targetFiles || ''}`;
  const lower = haystack.toLowerCase();

  const hasProdSignal =
    /(?:^|[\s`(])(?:app\/|components\/|lib\/|hooks\/|public\/|middleware\.ts|worker\.mjs|wrangler\.jsonc|next\.config\.|src\/routes\/|src\/middleware\/|src\/pages\/)/i.test(
      haystack
    ) ||
    /\b(turnstile|contact_limit|send_email|hsts|strict-transport-security|content-security-policy|x-frame-options|x-content-type-options|cloudflare ssl|cloudflare dashboard|workers observability|logpush|live header|\/api\/|roothtml|contactform|arnewsletterblock|guidevideoembed|feed\.xml|llms\.txt)\b/.test(
      lower
    );

  const hasBuildCiSignal =
    /(?:^|[\s`(])(?:scripts\/ci\.mjs|package\.json|pnpm-lock\.yaml|pnpm-workspace\.yaml|tsconfig\.json|\.npmrc|\.github\/|tests\/|dockerfile)/i.test(
      haystack
    ) ||
    /\b(pnpm audit|pnpm outdated|lighthouse|opennextjs|wrangler dev|miniflare|dependabot|renovate|sbom|cyclonedx|spdx|osv-scanner|frozen-lockfile|ci:release|ci:smoke|devdependencies)\b/.test(
      lower
    );

  const hasLocalSignal =
    /(?:^|[\s`(])(?:scripts\/daily_article|scripts\/publish_article|scripts\/gsc_audit|scripts\/console-check|scripts\/guide-cards|content-engine\/|\.playwright-mcp\/|~\/\.config|~\/\.npmrc)/i.test(
      haystack
    ) ||
    /\b(launchd|\.plist|autopilot|localcheckcmd|workstation|macOS user|agy\b|cwebp|local dev|localhost)\b/i.test(
      lower
    );

  if (hasProdSignal) return 'Production Runtime';
  if (hasBuildCiSignal) return 'Build/CI Tooling';
  if (hasLocalSignal) return 'Local Dev/Automation';

  if (
    area === 'client-web' ||
    area === 'client-mobile' ||
    area === 'backend-api' ||
    area === 'database-storage' ||
    area === 'auth-identity'
  ) {
    return 'Production Runtime';
  }
  if (area === 'supply-chain-deps') return 'Build/CI Tooling';
  if (area === 'infra-cicd') return 'Build/CI Tooling';
  return 'Production Runtime';
}

function normalizeExposureTier(raw, context) {
  const cleaned = stripBackticks(raw);
  if (/production\s+runtime/i.test(cleaned)) return 'Production Runtime';
  if (/build\/ci\s+tooling/i.test(cleaned)) return 'Build/CI Tooling';
  if (/local\s+dev\/automation/i.test(cleaned)) return 'Local Dev/Automation';
  return inferExposureTier(context);
}

function normalizeSeverity(raw, status) {
  const up = stripBackticks(raw).toUpperCase();
  if (up === 'CRITICAL' || up === 'HIGH' || up === 'MEDIUM' || up === 'LOW' || up === 'INFO') {
    return up;
  }
  if (status === 'NEEDS_RUNTIME_CHECK') return 'INFO';
  return 'LOW';
}

function parseReportMarkdown(markdownText) {
  const lines = markdownText.replace(/\r\n/g, '\n').split('\n');

  const meta = {
    title: 'OWASP Top 10:2025 Security Audit Report',
    repositoryRaw: '',
    repoName: 'Unknown Repository',
    repoPath: '',
    branchCommit: '',
    scanDate: '',
    scannerMode: 'Read-Only (0 files modified)',
    baseline: 'OWASP Top 10:2025',
    baselineUrl: 'https://top10.owasp.org/2025/',
  };

  // Parse H1 and top metadata list before ## 1.
  let idx = 0;
  while (idx < lines.length && !/^##\s+/.test(lines[idx])) {
    const line = lines[idx].trim();
    if (line.startsWith('# ')) {
      meta.title = stripEmDash(line.slice(2).trim());
    } else {
      const metaMatch = line.match(/^-\s+\*\*([^*]+)\*\*:\s*(.+)$/);
      if (metaMatch) {
        const key = metaMatch[1].trim().toLowerCase();
        const val = metaMatch[2].trim();
        if (key.includes('repository')) {
          meta.repositoryRaw = val;
          const repoParts = val.match(/^`([^`]+)`(?:\s*\(`([^`]+)`\))?/);
          if (repoParts) {
            meta.repoName = repoParts[1];
            meta.repoPath = repoParts[2] || '';
          } else {
            meta.repoName = stripBackticks(val);
          }
        } else if (key.includes('branch') || key.includes('commit')) {
          meta.branchCommit = stripBackticks(val);
        } else if (key.includes('scan date') || key === 'date') {
          meta.scanDate = stripBackticks(val);
        } else if (key.includes('scanner mode') || key.includes('mode')) {
          meta.scannerMode = stripBackticks(val);
        } else if (key.includes('baseline')) {
          meta.baseline = stripBackticks(val);
          const urlMatch = val.match(/https?:\/\/[^\s)]+/);
          if (urlMatch) {
            meta.baselineUrl = sanitizeHttpUrl(urlMatch[0]) || meta.baselineUrl;
          }
        }
      }
    }
    idx++;
  }

  // Split remaining lines into ## top-level sections
  const sections = [];
  let currentSec = null;
  for (; idx < lines.length; idx++) {
    const line = lines[idx];
    const h2 = line.match(/^##\s+(.+)$/);
    if (h2) {
      currentSec = { heading: h2[1].trim(), lines: [] };
      sections.push(currentSec);
    } else if (currentSec) {
      currentSec.lines.push(line);
    }
  }

  const report = {
    meta,
    executiveSummaryParagraphs: [],
    scorecardRows: [],
    scorecardNotes: [],
    areas: [],
    categories: [],
    backlogRows: [],
    extraSections: [],
  };

  for (const sec of sections) {
    const headingLower = sec.heading.toLowerCase();
    if (headingLower.startsWith('1.') || headingLower.includes('executive summary')) {
      parseSection1(sec.lines, report);
    } else if (headingLower.startsWith('2.') || headingLower.includes('detected repo areas')) {
      parseSection2(sec.lines, report);
    } else if (headingLower.startsWith('3.') || headingLower.includes('detailed findings')) {
      parseSection3(sec.lines, report);
    } else if (headingLower.startsWith('4.') || headingLower.includes('prioritized fix backlog')) {
      parseSection4(sec.lines, report);
    } else {
      report.extraSections.push({
        heading: sec.heading,
        lines: sec.lines,
      });
    }
  }

  // Ensure all 10 categories exist in canonical order
  const existingCatMap = new Map(report.categories.map((c) => [c.id, c]));
  report.categories = OWASP_CATEGORIES.map((canon) => {
    const found = existingCatMap.get(canon.id);
    if (found) {
      return {
        ...canon,
        ...found,
        title: found.title || canon.title,
        howToPreventUrl: getHowToPreventUrl(canon.id, found.sourceUrl),
      };
    }
    return {
      ...canon,
      sourceUrl: canon.url,
      howToPreventUrl: getHowToPreventUrl(canon.id, canon.url),
      areas: [],
    };
  });

  // Ensure all 7 canonical areas exist
  const parsedAreaMap = new Map(report.areas.map((a) => [a.id, a]));
  report.areas = CANONICAL_AREAS.map((canon) => {
    const found = parsedAreaMap.get(canon.id);
    if (found) return { ...canon, ...found };
    return {
      id: canon.id,
      label: canon.label,
      present: false,
      status: 'Not Present',
      stack: '-',
      paths: '-',
      assignedIds: '-',
    };
  });

  // Reconcile findings, fix links, exposure tiers, and metrics
  reconcileReport(report);

  return report;
}

function parseSection1(lines, report) {
  let seenTable = false;
  let i = 0;
  let noteBuffer = [];

  while (i < lines.length) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed === '---') {
      i++;
      continue;
    }

    if (trimmed.startsWith('|')) {
      const table = parseMarkdownTable(lines, i);
      seenTable = true;
      const colMap = table.headers.map((h) => h.toLowerCase());
      const findCol = (needle) => colMap.findIndex((h) => h.includes(needle));
      const cId = findCol('owasp');
      const cCat = findCol('category');
      const cStatus = findCol('status');
      const cCrit = findCol('critical');
      const cHigh = findCol('high');
      const cMed = findCol('medium');
      const cLow = findCol('low');
      const cInfo = findCol('info');
      const cRc = findCol('runtime');
      const cAreas = findCol('area');

      for (const row of table.rows) {
        const rawId = stripMarkdownWrapper(row[cId >= 0 ? cId : 0] || '');
        const idMatch = rawId.match(/^(A\d{2})/);
        if (!idMatch) continue;
        report.scorecardRows.push({
          id: idMatch[1],
          fullId: rawId,
          category: stripMarkdownWrapper(row[cCat >= 0 ? cCat : 1] || ''),
          status: stripBackticks(row[cStatus >= 0 ? cStatus : 2] || ''),
          critical: parseInt(stripMarkdownWrapper(row[cCrit] || '0'), 10) || 0,
          high: parseInt(stripMarkdownWrapper(row[cHigh] || '0'), 10) || 0,
          medium: parseInt(stripMarkdownWrapper(row[cMed] || '0'), 10) || 0,
          low: parseInt(stripMarkdownWrapper(row[cLow] || '0'), 10) || 0,
          info: cInfo >= 0 ? parseInt(stripMarkdownWrapper(row[cInfo] || '0'), 10) || 0 : 0,
          runtimeCheck: parseInt(stripMarkdownWrapper(row[cRc] || '0'), 10) || 0,
          applicableAreas: row[cAreas >= 0 ? cAreas : row.length - 1] || '',
        });
      }
      i = table.nextIndex;
      continue;
    }

    if (!seenTable) {
      report.executiveSummaryParagraphs.push(trimmed);
    } else {
      noteBuffer.push(trimmed);
    }
    i++;
  }

  report.scorecardNotes = noteBuffer;
}

function parseSection2(lines, report) {
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].trim().startsWith('|')) {
      const table = parseMarkdownTable(lines, i);
      for (const row of table.rows) {
        const id = stripBackticks(row[0] || '').toLowerCase();
        if (!id) continue;
        const statusRaw = stripBackticks(row[1] || '');
        const present = /^present$/i.test(statusRaw);
        const canon = CANONICAL_AREAS.find((a) => a.id === id);
        report.areas.push({
          id,
          label: canon ? canon.label : id,
          present,
          status: present ? 'Present' : 'Not Present',
          stack: row[2] || '-',
          paths: row[3] || '-',
          assignedIds: row[4] || '-',
        });
      }
      break;
    }
  }
}

function parseSection3(lines, report) {
  let currentCategory = null;
  let currentAreaBlock = null;
  let mode = null; // 'triggered' | 'fixes' | 'audit'
  let currentFinding = null;
  let activeField = null; // 'question' | 'evidence' | 'impact' | 'officialFixes'

  const flushFinding = () => {
    if (currentFinding && currentAreaBlock) {
      currentFinding.question = currentFinding.question.trim();
      currentFinding.evidence = currentFinding.evidenceLines.join('\n').trim();
      currentFinding.impact = currentFinding.impact.trim();
      currentAreaBlock.findings.push(currentFinding);
    }
    currentFinding = null;
    activeField = null;
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();

    if (trimmed === '---') {
      flushFinding();
      continue;
    }

    // Category heading: ### A01:2025 Broken Access Control
    const catMatch = trimmed.match(/^###\s+(A\d{2})(?::\d{4})?\s+(.+)$/);
    if (catMatch) {
      flushFinding();
      const id = catMatch[1];
      currentCategory = {
        id,
        fullId: `${id}:2025`,
        title: catMatch[2].trim(),
        sourceUrl: OWASP_BY_ID[id]?.url || '',
        areas: [],
      };
      report.categories.push(currentCategory);
      currentAreaBlock = null;
      mode = null;
      continue;
    }

    // Source line: Source: `https://...`
    if (currentCategory && !currentAreaBlock && /^Source:\s*/i.test(trimmed)) {
      const urlMatch = trimmed.match(/https?:\/\/[^\s`]+/);
      if (urlMatch) {
        currentCategory.sourceUrl = sanitizeHttpUrl(urlMatch[0]) || currentCategory.sourceUrl;
      }
      continue;
    }

    // Area heading: #### Area: `client-web`
    const areaMatch = trimmed.match(/^####\s+Area:\s*`?([a-z0-9-]+)`?/i);
    if (areaMatch && currentCategory) {
      flushFinding();
      currentAreaBlock = {
        area: areaMatch[1].toLowerCase(),
        findings: [],
        fixes: [],
        auditTrail: [],
      };
      currentCategory.areas.push(currentAreaBlock);
      mode = null;
      continue;
    }

    // Subsection headings: ##### ...
    if (trimmed.startsWith('##### ') && currentAreaBlock) {
      flushFinding();
      const subLower = trimmed.toLowerCase();
      if (subLower.includes('triggered')) {
        mode = 'triggered';
      } else if (subLower.includes('classified official fixes') || subLower.includes('fixes to apply')) {
        mode = 'fixes';
      } else if (subLower.includes('compact audit trail') || subLower.includes('audit trail')) {
        mode = 'audit';
      } else {
        mode = null;
      }
      continue;
    }

    if (!currentAreaBlock) continue;

    if (mode === 'triggered') {
      // New finding header:
      // - **`A01-Q01`** | **Status**: `PARTIAL` | **Severity**: `LOW` [| **Exposure Tier**: `...`]
      const findingHeader = line.match(
        /^-\s+(?:\*\*)?`?(A\d{2}-Q\d{2})`?(?:\*\*)?\s*\|\s*(?:\*\*)?Status(?:\*\*)?:\s*`?([^|`]+)`?\s*\|\s*(?:\*\*)?Severity(?:\*\*)?:\s*`?([^|`]+)`?(?:\s*\|\s*(?:\*\*)?Exposure\s*Tier(?:\*\*)?:\s*`?([^|`]+)`?)?/i
      );
      if (findingHeader) {
        flushFinding();
        const status = stripBackticks(findingHeader[2]).toUpperCase();
        const severity = normalizeSeverity(findingHeader[3], status);
        currentFinding = {
          categoryId: currentCategory.id,
          area: currentAreaBlock.area,
          questionId: findingHeader[1],
          status,
          severity,
          rawExposureTier: findingHeader[4] ? stripBackticks(findingHeader[4]) : '',
          question: '',
          evidenceLines: [],
          evidence: '',
          impact: '',
          inlineOfficialFixes: [],
        };
        continue;
      }

      if (currentFinding) {
        // Direct child field:   - **Question**: ...
        const childField = line.match(
          /^\s{2,4}-\s+(?:\*\*)?(Question|Evidence|Impact|Official Fixes)(?:\*\*)?:\s*(.*)$/i
        );
        if (childField) {
          const fieldName = childField[1].toLowerCase();
          const rest = childField[2].trim();
          if (fieldName === 'question') {
            activeField = 'question';
            currentFinding.question = rest;
          } else if (fieldName === 'evidence') {
            activeField = 'evidence';
            if (rest) currentFinding.evidenceLines.push(rest);
          } else if (fieldName === 'impact') {
            activeField = 'impact';
            currentFinding.impact = rest;
          } else if (fieldName === 'official fixes') {
            activeField = 'officialFixes';
            const ids = rest.match(/A\d{2}-P\d{2}/g);
            if (ids) currentFinding.inlineOfficialFixes.push(...ids);
          }
          continue;
        }

        // Indented continuation line or sub-bullet inside Evidence / Impact / Question
        if (/^\s{4,}-\s+/.test(line) || (/^\s{2,}/.test(line) && trimmed.length > 0)) {
          if (activeField === 'evidence') {
            currentFinding.evidenceLines.push(trimmed);
          } else if (activeField === 'impact') {
            currentFinding.impact = currentFinding.impact
              ? `${currentFinding.impact} ${trimmed}`
              : trimmed;
          } else if (activeField === 'question') {
            currentFinding.question = currentFinding.question
              ? `${currentFinding.question} ${trimmed}`
              : trimmed;
          }
          continue;
        }
      }
    } else if (mode === 'fixes') {
      if (/^-\s+None\b/i.test(trimmed)) continue;
      if (trimmed.startsWith('- ')) {
        const fixBody = trimmed.slice(2).trim();
        // Extract leading control IDs before (Addresses ...) or :
        const colonIdx = fixBody.indexOf(':');
        const head = colonIdx !== -1 ? fixBody.slice(0, colonIdx) : fixBody;
        const guidance = colonIdx !== -1 ? fixBody.slice(colonIdx + 1).trim() : fixBody;

        // Separate control IDs (A0x-Pnn) from addressed question IDs
        const addrMatch = head.match(/\(([^)]+)\)/);
        const addrText = addrMatch ? addrMatch[1] : '';
        const headWithoutParens = addrMatch ? head.replace(addrMatch[0], '') : head;
        const controlIds = Array.from(new Set(headWithoutParens.match(/A\d{2}-P\d{2}/g) || []));
        const addressedQuestions = expandQuestionIds(addrText, currentCategory.id);
        const crossRefControls = Array.from(
          new Set((addrText.match(/A\d{2}-P\d{2}/g) || []))
        );

        currentAreaBlock.fixes.push({
          controlIds,
          addressedQuestions,
          crossRefControls,
          head: head.trim(),
          guidance,
          raw: fixBody,
        });
      }
    } else if (mode === 'audit') {
      if (trimmed.startsWith('|')) {
        const table = parseMarkdownTable(lines, i);
        for (const row of table.rows) {
          const qid = stripBackticks(row[0] || '');
          if (!qid) continue;
          currentAreaBlock.auditTrail.push({
            questionId: qid,
            status: stripBackticks(row[1] || ''),
            rationale: row[2] || '',
          });
        }
        i = table.nextIndex - 1;
      }
    }
  }

  flushFinding();
}

function parseSection4(lines, report) {
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].trim().startsWith('|')) {
      const table = parseMarkdownTable(lines, i);
      const headers = table.headers.map((h) => h.toLowerCase());
      const col = (pred) => headers.findIndex(pred);

      const idxPriority = col((h) => h.includes('priority'));
      const idxSeverity = col((h) => h.includes('severity'));
      const idxTier = col((h) => h.includes('exposure'));
      const idxOwasp = col((h) => h.includes('owasp'));
      const idxArea = col((h) => h.includes('area'));
      const idxQuestion = col((h) => h.includes('question'));
      const idxControl = col((h) => h.includes('control'));
      const idxTarget = col((h) => h.includes('target') || h.includes('file'));
      const idxAction = col((h) => h.includes('action') || h.includes('recommended'));

      for (const row of table.rows) {
        const priority = stripBackticks(row[idxPriority >= 0 ? idxPriority : 0] || '');
        const severity = stripBackticks(row[idxSeverity >= 0 ? idxSeverity : 1] || '');
        const rawTier = idxTier >= 0 ? stripBackticks(row[idxTier] || '') : '';
        const owaspRaw = row[idxOwasp >= 0 ? idxOwasp : 2] || '';
        const areaRaw = row[idxArea >= 0 ? idxArea : 3] || '';
        const questionRaw = row[idxQuestion >= 0 ? idxQuestion : 4] || '';
        const controlsRaw = row[idxControl >= 0 ? idxControl : 5] || '';
        const targetFiles = row[idxTarget >= 0 ? idxTarget : 6] || '';
        const recommendedAction = row[idxAction >= 0 ? idxAction : row.length - 1] || '';

        const primaryArea = stripBackticks(areaRaw.split(',')[0] || '').toLowerCase();
        const exposureTier = normalizeExposureTier(rawTier, {
          area: primaryArea,
          evidence: `${targetFiles} ${recommendedAction}`,
          question: recommendedAction,
          targetFiles,
        });

        report.backlogRows.push({
          priority,
          severity,
          exposureTier,
          owaspRaw,
          owaspIds: Array.from(new Set(owaspRaw.match(/A\d{2}/g) || [])),
          areaRaw,
          areas: areaRaw
            .split(',')
            .map((s) => stripBackticks(s).toLowerCase())
            .filter(Boolean),
          questionRaw,
          questionIds: expandQuestionIds(questionRaw),
          controlsRaw,
          targetFiles,
          recommendedAction,
        });
      }
      break;
    }
  }
}

function reconcileReport(report) {
  const allFindings = [];
  const findingLookup = new Map(); // `${area}:${qid}` -> cardId
  const findingByQid = new Map(); // `${qid}` -> first cardId

  let totalAuditChecks = 0;
  let passCount = 0;
  let naCount = 0;
  let resolvedCount = 0;

  const stats = {
    totalTriggered: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    runtimeCheck: 0,
    infoTriggered: 0,
    auditTotal: 0,
    auditPass: 0,
    auditNa: 0,
    auditResolved: 0,
    totalEvaluations: 0,
    presentAreas: report.areas.filter((a) => a.present).length,
    totalAreas: report.areas.length,
    byCategory: {},
    byArea: {},
    byTier: {
      'Production Runtime': 0,
      'Build/CI Tooling': 0,
      'Local Dev/Automation': 0,
    },
  };

  for (const area of report.areas) {
    stats.byArea[area.id] = {
      triggered: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      runtimeCheck: 0,
      audit: 0,
    };
  }

  for (const cat of report.categories) {
    const catStats = {
      triggered: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      runtimeCheck: 0,
      infoTriggered: 0,
      audit: 0,
    };

    for (const areaBlock of cat.areas) {
      if (!stats.byArea[areaBlock.area]) {
        stats.byArea[areaBlock.area] = {
          triggered: 0,
          critical: 0,
          high: 0,
          medium: 0,
          low: 0,
          runtimeCheck: 0,
          audit: 0,
        };
      }

      for (const f of areaBlock.findings) {
        const cardId = `finding-${slugId(areaBlock.area)}-${slugId(f.questionId)}`;
        f.cardId = cardId;
        f.exposureTier = normalizeExposureTier(f.rawExposureTier, {
          area: areaBlock.area,
          evidence: f.evidence,
          question: f.question,
        });
        f.fileRefs = extractFileRefs(f.evidence);

        // Determine severity filter bucket: NEEDS_RUNTIME_CHECK is grouped under RUNTIME_CHECK
        f.filterSeverity =
          f.status === 'NEEDS_RUNTIME_CHECK' ? 'RUNTIME_CHECK' : f.severity;

        // Match official fixes in this area block that address this questionId
        const matchedFixes = areaBlock.fixes.filter((fix) =>
          fix.addressedQuestions.includes(f.questionId)
        );
        f.matchedFixes = matchedFixes;

        if (!findingLookup.has(`${areaBlock.area}:${f.questionId}`)) {
          findingLookup.set(`${areaBlock.area}:${f.questionId}`, cardId);
        }
        if (!findingByQid.has(f.questionId)) {
          findingByQid.set(f.questionId, cardId);
        }

        allFindings.push(f);
        stats.totalTriggered++;
        catStats.triggered++;
        stats.byArea[areaBlock.area].triggered++;

        if (f.filterSeverity === 'RUNTIME_CHECK') {
          stats.runtimeCheck++;
          catStats.runtimeCheck++;
          stats.byArea[areaBlock.area].runtimeCheck++;
        } else if (f.severity === 'CRITICAL') {
          stats.critical++;
          catStats.critical++;
          stats.byArea[areaBlock.area].critical++;
        } else if (f.severity === 'HIGH') {
          stats.high++;
          catStats.high++;
          stats.byArea[areaBlock.area].high++;
        } else if (f.severity === 'MEDIUM') {
          stats.medium++;
          catStats.medium++;
          stats.byArea[areaBlock.area].medium++;
        } else if (f.severity === 'LOW') {
          stats.low++;
          catStats.low++;
          stats.byArea[areaBlock.area].low++;
        } else {
          stats.infoTriggered++;
          catStats.infoTriggered++;
        }

        stats.byTier[f.exposureTier] = (stats.byTier[f.exposureTier] || 0) + 1;
      }

      for (const audit of areaBlock.auditTrail) {
        totalAuditChecks++;
        catStats.audit++;
        stats.byArea[areaBlock.area].audit++;
        const st = audit.status.toUpperCase();
        if (st === 'PASS') passCount++;
        else if (st === 'N/A') naCount++;
        else if (st.startsWith('RESOLVED')) resolvedCount++;
      }
    }

    stats.byCategory[cat.id] = catStats;
  }

  stats.auditTotal = totalAuditChecks;
  stats.auditPass = passCount;
  stats.auditNa = naCount;
  stats.auditResolved = resolvedCount;
  stats.totalEvaluations = stats.totalTriggered + totalAuditChecks;

  report.stats = stats;
  report.allFindings = allFindings;
  report.findingLookup = findingLookup;
  report.findingByQid = findingByQid;
}

/**
 * Render Evidence string cleanly: supports primary prose plus indented sub-bullets.
 */
function renderEvidenceBlock(evidenceText) {
  const lines = evidenceText.split('\n');
  const parts = [];
  let currentList = [];

  const flushList = () => {
    if (currentList.length > 0) {
      parts.push(`<ul class="evidence-sublist">${currentList.join('')}</ul>`);
      currentList = [];
    }
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith('- ')) {
      currentList.push(`<li>${renderInlineMarkdown(trimmed.slice(2).trim())}</li>`);
    } else {
      flushList();
      parts.push(`<p class="evidence-prose">${renderInlineMarkdown(trimmed)}</p>`);
    }
  }
  flushList();
  return parts.join('');
}

function severityLabel(sev) {
  switch (sev) {
    case 'CRITICAL':
      return 'Critical';
    case 'HIGH':
      return 'High';
    case 'MEDIUM':
      return 'Medium';
    case 'LOW':
      return 'Low';
    case 'RUNTIME_CHECK':
      return 'Runtime check';
    case 'INFO':
      return 'Info';
    default:
      return sev;
  }
}

function severityTokenVar(sev) {
  switch (sev) {
    case 'CRITICAL':
      return 'var(--sev-critical)';
    case 'HIGH':
      return 'var(--sev-high)';
    case 'MEDIUM':
      return 'var(--sev-medium)';
    case 'LOW':
      return 'var(--sev-low)';
    case 'RUNTIME_CHECK':
      return 'var(--sev-runtime)';
    case 'PASS':
      return 'var(--sev-pass)';
    default:
      return 'var(--sev-info)';
  }
}

function severityTintVar(sev) {
  switch (sev) {
    case 'CRITICAL':
      return 'var(--sev-critical-bg)';
    case 'HIGH':
      return 'var(--sev-high-bg)';
    case 'MEDIUM':
      return 'var(--sev-medium-bg)';
    case 'LOW':
      return 'var(--sev-low-bg)';
    case 'RUNTIME_CHECK':
      return 'var(--sev-runtime-bg)';
    default:
      return 'var(--sev-info-bg)';
  }
}

function statusDisplay(status) {
  if (status === 'FAIL') return 'Fail';
  if (status === 'PARTIAL') return 'Partial';
  if (status === 'NEEDS_RUNTIME_CHECK') return 'Needs runtime check';
  return status;
}

function priorityDisplay(priority) {
  const up = String(priority ?? '').trim().toUpperCase();
  if (up === 'RUNTIME_CHECK') return 'Runtime check';
  return String(priority ?? '').trim();
}

function formatBacklogSeverity(raw) {
  return stripAllBackticks(raw)
    .replace(/\bCRITICAL\b/gi, 'Critical')
    .replace(/\bHIGH\b/gi, 'High')
    .replace(/\bMEDIUM\b/gi, 'Medium')
    .replace(/\bLOW\b/gi, 'Low')
    .replace(/\bINFO\b/gi, 'Info')
    .replace(/\bRUNTIME_CHECK\b/gi, 'Runtime check');
}

function auditStatusDisplay(status) {
  const up = String(status ?? '').trim().toUpperCase();
  if (up === 'PASS') return 'Pass';
  if (up === 'N/A') return 'N/A';
  if (up.startsWith('RESOLVED')) {
    return 'Resolved' + String(status).trim().slice(8);
  }
  return status;
}

function renderExternalIconSvg() {
  return `<svg class="icon-external" width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M6.5 3.5H3.5C2.95 3.5 2.5 3.95 2.5 4.5V12.5C2.5 13.05 2.95 13.5 3.5 13.5H11.5C12.05 13.5 12.5 13.05 12.5 12.5V9.5M9.5 2.5H13.5M13.5 2.5V6.5M13.5 2.5L7.5 8.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
}

function renderSunIconSvg() {
  return `<svg class="icon-theme icon-sun" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true"><circle cx="8" cy="8" r="3" stroke="currentColor" stroke-width="1.5"/><path d="M8 1.5V3M8 13V14.5M1.5 8H3M13 8H14.5M3.4 3.4L4.45 4.45M11.55 11.55L12.6 12.6M12.6 3.4L11.55 4.45M4.45 11.55L3.4 12.6" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>`;
}

function renderMoonIconSvg() {
  return `<svg class="icon-theme icon-moon" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M13.5 9.8A5.75 5.75 0 0 1 6.2 2.5a5.75 5.75 0 1 0 7.3 7.3Z" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
}

function renderPrintIconSvg() {
  return `<svg class="icon-print" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M4.5 5.5V2.5H11.5V5.5M4.5 11.5H3C2.45 11.5 2 11.05 2 10.5V7C2 6.45 2.45 6 3 6H13C13.55 6 14 6.45 14 7V10.5C14 11.05 13.55 11.5 13 11.5H11.5M4.5 9.5H11.5V13.5H4.5V9.5Z" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/></svg>`;
}

/**
 * Pure inline SVG Severity Composition Stacked Horizontal Bar + Clickable Swatch Legend.
 * Follows Hallmark data-viz.md: parts of a whole -> stacked horizontal bar (no donut).
 */
function renderSeverityCompositionChart(stats) {
  const buckets = [
    { key: 'CRITICAL', label: 'Critical', count: stats.critical, color: 'var(--sev-critical)', filterable: true },
    { key: 'HIGH', label: 'High', count: stats.high, color: 'var(--sev-high)', filterable: true },
    { key: 'MEDIUM', label: 'Medium', count: stats.medium, color: 'var(--sev-medium)', filterable: true },
    { key: 'LOW', label: 'Low', count: stats.low, color: 'var(--sev-low)', filterable: true },
    { key: 'RUNTIME_CHECK', label: 'Runtime check', count: stats.runtimeCheck, color: 'var(--sev-runtime)', filterable: true },
    ...(stats.infoTriggered > 0
      ? [{ key: 'INFO', label: 'Info note', count: stats.infoTriggered, color: 'var(--sev-info)', filterable: true }]
      : []),
    { key: 'PASS_NA', label: 'Pass / N/A', count: stats.auditTotal, color: 'var(--sev-pass)', filterable: false },
  ];

  const total = buckets.reduce((sum, b) => sum + b.count, 0) || 1;
  const svgW = 640;
  const barH = 22;
  const gap = 3;
  const nonZero = buckets.filter((b) => b.count > 0);
  const usableW = Math.max(100, svgW - Math.max(0, nonZero.length - 1) * gap);

  let xCursor = 0;
  const segmentsSvg = nonZero
    .map((b, idx) => {
      const rawW = (b.count / total) * usableW;
      const w = idx === nonZero.length - 1 ? Math.max(4, svgW - xCursor) : Math.max(4, rawW);
      const pct = ((b.count / total) * 100).toFixed(1);
      const rxAttr = idx === 0 || idx === nonZero.length - 1 ? ' rx="2"' : '';
      const interactiveAttrs = b.filterable
        ? ` class="sev-bar-seg is-clickable" tabindex="0" role="button" data-sev-seg="${escapeHtml(b.key)}" data-sev-label="${escapeHtml(b.label)}" data-sev-count="${b.count}" data-sev-pct="${pct}" aria-label="Filter by ${escapeHtml(b.label)}: ${b.count} (${pct}%)"`
        : ` class="sev-bar-seg" data-sev-seg="${escapeHtml(b.key)}" data-sev-label="${escapeHtml(b.label)}" data-sev-count="${b.count}" data-sev-pct="${pct}"`;
      const rect = `<rect x="${xCursor.toFixed(1)}" y="2" width="${w.toFixed(1)}" height="${barH}"${rxAttr} fill="${b.color}"${interactiveAttrs}><title>${escapeHtml(b.label)}: ${b.count} (${pct}%)</title></rect>`;
      xCursor += w + gap;
      return rect;
    })
    .join('');

  const legendItems = buckets
    .map((b) => {
      const pct = ((b.count / total) * 100).toFixed(1);
      if (b.filterable) {
        return `
          <button type="button" class="sev-legend-item" data-sev-legend="${escapeHtml(b.key)}" data-sev-label="${escapeHtml(b.label)}" data-sev-count="${b.count}" data-sev-pct="${pct}" aria-label="Filter by ${escapeHtml(b.label)}: ${b.count} (${pct}%)">
            <span class="legend-swatch" style="background-color: ${b.color};"></span>
            <span class="legend-name">${escapeHtml(b.label)}</span>
            <span class="legend-count tnum">${b.count}</span>
            <span class="legend-pct tnum">${pct}%</span>
          </button>
        `;
      }
      return `
        <div class="sev-legend-item is-static" data-sev-legend="${escapeHtml(b.key)}" data-sev-label="${escapeHtml(b.label)}" data-sev-count="${b.count}" data-sev-pct="${pct}">
          <span class="legend-swatch" style="background-color: ${b.color};"></span>
          <span class="legend-name">${escapeHtml(b.label)}</span>
          <span class="legend-count tnum">${b.count}</span>
          <span class="legend-pct tnum">${pct}%</span>
        </div>
      `;
    })
    .join('');

  const defaultReadout = `${stats.totalTriggered} triggered findings and ${stats.auditTotal} passed or N/A checks (${stats.totalEvaluations} evaluations)`;

  return `
    <div class="viz-subsection">
      <div class="viz-header">
        <h3 class="viz-title">Severity composition</h3>
        <span class="viz-subtitle tnum">${stats.totalEvaluations} total evaluations</span>
      </div>
      <div class="sev-stack-wrap">
        <svg class="sev-stack-svg" viewBox="0 0 ${svgW} 26" width="100%" height="26" preserveAspectRatio="none" role="img" aria-label="Severity composition stacked horizontal bar">
          <rect x="0" y="2" width="${svgW}" height="${barH}" rx="2" fill="var(--paper-3)" />
          ${segmentsSvg}
        </svg>
        <p class="sev-readout tnum" id="sev-hover-readout" data-default-readout="${escapeHtml(defaultReadout)}">${escapeHtml(defaultReadout)}</p>
      </div>
      <div class="sev-legend-grid" aria-label="Severity breakdown legend">
        ${legendItems}
      </div>
    </div>
  `;
}

/**
 * Pure inline SVG OWASP Top 10:2025 Stacked Horizontal Bar Chart (A01..A10).
 * 20px bars, 2-3px segment gaps, 1px hairline vertical gridlines, tabular totals.
 */
function renderOwaspStackedBarChart(categories, stats) {
  const rawMax = Math.max(
    1,
    ...categories.map((c) => stats.byCategory[c.id]?.triggered || 0)
  );
  // Round axis max up slightly to a clean tick when > 4
  const axisMax = rawMax <= 5 ? rawMax : Math.ceil(rawMax / 5) * 5;

  const rowHeight = 34;
  const padTop = 28;
  const padBottom = 8;
  const labelW = 228;
  const barAreaW = 392;
  const countW = 60;
  const svgW = labelW + barAreaW + countW;
  const svgH = padTop + categories.length * rowHeight + padBottom;
  const trackW = barAreaW - 8;

  // 4 hairline vertical gridlines (0, 1/3, 2/3, max)
  const rawTicks = [0, Math.round(axisMax / 3), Math.round((axisMax * 2) / 3), axisMax];
  const ticks = Array.from(new Set(rawTicks));
  const gridSvg = ticks
    .map((tick) => {
      const x = labelW + (tick / axisMax) * trackW;
      const anchor = tick === 0 ? 'start' : tick === axisMax ? 'end' : 'middle';
      return `
        <line x1="${x.toFixed(1)}" y1="20" x2="${x.toFixed(1)}" y2="${svgH - padBottom}" stroke="var(--rule)" stroke-width="1" />
        <text class="bar-axis-tick tnum" x="${x.toFixed(1)}" y="14" text-anchor="${anchor}">${tick}</text>
      `;
    })
    .join('');

  const rowsSvg = categories
    .map((cat, idx) => {
      const y = padTop + idx * rowHeight;
      const cStats = stats.byCategory[cat.id] || {
        triggered: 0,
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        runtimeCheck: 0,
        infoTriggered: 0,
      };
      const segments = [
        { val: cStats.critical, color: 'var(--sev-critical)', label: 'Critical' },
        { val: cStats.high, color: 'var(--sev-high)', label: 'High' },
        { val: cStats.medium, color: 'var(--sev-medium)', label: 'Medium' },
        { val: cStats.low, color: 'var(--sev-low)', label: 'Low' },
        { val: cStats.runtimeCheck, color: 'var(--sev-runtime)', label: 'Runtime check' },
        { val: cStats.infoTriggered, color: 'var(--sev-info)', label: 'Info' },
      ].filter((s) => s.val > 0);

      let xCursor = labelW;
      const segGap = 2;
      const rects = segments
        .map((s, sIdx) => {
          const w = Math.max(4, (s.val / axisMax) * trackW - (segments.length > 1 ? segGap : 0));
          const rxAttr = sIdx === segments.length - 1 ? ' rx="2"' : '';
          const rect = `<rect x="${xCursor.toFixed(1)}" y="${y + 7}" width="${w.toFixed(1)}" height="20"${rxAttr} fill="${s.color}"><title>${escapeHtml(cat.fullId)} ${escapeHtml(s.label)}: ${s.val}</title></rect>`;
          xCursor += w + segGap;
          return rect;
        })
        .join('');

      const trackBg = `<rect x="${labelW}" y="${y + 7}" width="${trackW}" height="20" rx="2" fill="var(--paper-3)" />`;

      return `
        <a href="#cat-${escapeHtml(cat.id)}" class="bar-row-link" data-scroll-cat="${escapeHtml(cat.id)}" aria-label="Jump to ${escapeHtml(cat.fullId)} ${escapeHtml(cat.title)} (${cStats.triggered} issues)">
          <rect class="bar-row-hit" x="0" y="${y + 1}" width="${svgW}" height="${rowHeight - 2}" rx="4" fill="transparent" />
          <text class="bar-id tnum" x="6" y="${y + 21}">${escapeHtml(cat.id)}</text>
          <text class="bar-name" x="48" y="${y + 21}">${escapeHtml(cat.shortTitle)}</text>
          ${trackBg}
          ${rects}
          <text class="bar-total tnum" x="${svgW - 6}" y="${y + 21}" text-anchor="end">${cStats.triggered}</text>
        </a>
      `;
    })
    .join('');

  return `
    <div class="viz-subsection viz-subsection-divider">
      <div class="viz-header">
        <h3 class="viz-title">OWASP Top 10:2025 risk breakdown</h3>
        <span class="viz-subtitle">Click any row to jump</span>
      </div>
      <div class="bar-chart-wrap">
        <svg class="bar-chart-svg" viewBox="0 0 ${svgW} ${svgH}" width="100%" role="img" aria-label="OWASP Top 10 2025 stacked horizontal bar chart">
          ${gridSvg}
          ${rowsSvg}
        </svg>
      </div>
    </div>
  `;
}

/**
 * Right Panel: Exposure Tier Proportional Bars + 7-Area Architecture Strip.
 */
function renderExposureAndArchitecturePanel(areas, stats) {
  const tierTotal = Math.max(1, stats.totalTriggered);
  const tierMeta = [
    { name: 'Production Runtime', color: 'var(--tier-prod)' },
    { name: 'Build/CI Tooling', color: 'var(--tier-build)' },
    { name: 'Local Dev/Automation', color: 'var(--tier-local)' },
  ];

  const tierRows = tierMeta
    .map((t) => {
      const count = stats.byTier[t.name] || 0;
      const pctNum = (count / tierTotal) * 100;
      const pct = pctNum.toFixed(1);
      const fillW = Math.max(count > 0 ? 6 : 0, (count / tierTotal) * 320);
      return `
        <button type="button" class="tier-row" data-filter-trigger="tier" data-filter-value="${escapeHtml(t.name)}" aria-label="Filter by ${escapeHtml(t.name)}: ${count} (${pct}%)">
          <span class="tier-row-top">
            <span class="tier-row-label">
              <span class="legend-swatch" style="background-color: ${t.color};"></span>
              <span class="tier-name">${escapeHtml(t.name)}</span>
            </span>
            <span class="tier-metrics tnum">
              <span class="tier-count">${count}</span>
              <span class="tier-pct">${pct}%</span>
            </span>
          </span>
          <svg class="tier-bar-svg" viewBox="0 0 320 10" width="100%" height="10" preserveAspectRatio="none" aria-hidden="true">
            <rect x="0" y="0" width="320" height="10" rx="2" fill="var(--paper-3)" />
            ${count > 0 ? `<rect x="0" y="0" width="${fillW.toFixed(1)}" height="10" rx="2" fill="${t.color}" />` : ''}
          </svg>
        </button>
      `;
    })
    .join('');

  const archRows = areas
    .map((area) => {
      const aStats = stats.byArea[area.id] || { triggered: 0, audit: 0 };
      const cleanStack = stripAllBackticks(area.stack);
      const stackHint =
        area.present && cleanStack && cleanStack !== '-'
          ? cleanStack
          : 'Not detected in repository';

      if (area.present) {
        return `
          <button type="button" class="arch-row is-present" data-filter-trigger="area" data-filter-value="${escapeHtml(area.id)}" aria-label="View findings for ${escapeHtml(area.id)}: ${aStats.triggered} triggered">
            <span class="arch-row-main">
              <span class="arch-row-head">
                <span class="arch-id">${escapeHtml(area.id)}</span>
                <span class="arch-status-present">Present</span>
              </span>
              <span class="arch-stack">${escapeHtml(stackHint)}</span>
            </span>
            <span class="arch-count-num tnum">${aStats.triggered}</span>
          </button>
        `;
      }

      return `
        <div class="arch-row is-absent">
          <span class="arch-row-main">
            <span class="arch-row-head">
              <span class="arch-id">${escapeHtml(area.id)}</span>
              <span class="arch-status-absent">Not present</span>
            </span>
            <span class="arch-stack">${escapeHtml(stackHint)}</span>
          </span>
          <span class="arch-count-muted tnum">0</span>
        </div>
      `;
    })
    .join('');

  return `
    <div class="viz-card">
      <div class="viz-subsection">
        <div class="viz-header">
          <h3 class="viz-title">Exposure tiers</h3>
          <span class="viz-subtitle tnum">${stats.totalTriggered} triggered</span>
        </div>
        <div class="tier-list" aria-label="Exposure tier breakdown">
          ${tierRows}
        </div>
      </div>

      <div class="viz-subsection viz-subsection-divider">
        <div class="viz-header">
          <h3 class="viz-title">7-area architecture</h3>
          <span class="viz-subtitle tnum">${stats.presentAreas} / ${stats.totalAreas} active</span>
        </div>
        <div class="arch-list" aria-label="7 canonical repository areas">
          ${archRows}
        </div>
      </div>
    </div>
  `;
}

function renderRiskOverviewStage(report) {
  const { stats } = report;
  return `
    <section class="section-block" aria-labelledby="heading-viz">
      <h2 class="section-title" id="heading-viz">Risk distribution &amp; architecture</h2>
      <div class="viz-stage">
        <div class="viz-card">
          ${renderSeverityCompositionChart(stats)}
          ${renderOwaspStackedBarChart(report.categories, stats)}
        </div>
        ${renderExposureAndArchitecturePanel(report.areas, stats)}
      </div>
    </section>
  `;
}

function renderChevronIconSvg() {
  return `<svg class="icon-chevron" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M5.5 3.5L10.5 8L5.5 12.5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
}

function renderBacklogWorkstreams(report) {
  if (!report.backlogRows.length) return '';

  const itemsHtml = report.backlogRows
    .map((row) => {
      const primaryOwasp = row.owaspIds[0] || 'A01';
      const owaspLinks = row.owaspIds.length
        ? row.owaspIds
            .map((id) => {
              const url = getHowToPreventUrl(id);
              return `<a class="backlog-owasp-link" href="${escapeHtml(url)}" target="_blank" rel="noopener noreferrer" title="Open OWASP 2025 How to Prevent for ${escapeHtml(id)}">${escapeHtml(id)}:2025</a>`;
            })
            .join('')
        : `<a class="backlog-owasp-link" href="${escapeHtml(getHowToPreventUrl(primaryOwasp))}" target="_blank" rel="noopener noreferrer">${renderInlineMarkdown(row.owaspRaw)}</a>`;

      const primaryArea = row.areas[0] || '';
      const qidLinks = row.questionIds.length
        ? row.questionIds
            .map((qid) => {
              const targetId =
                (primaryArea && report.findingLookup.get(`${primaryArea}:${qid}`)) ||
                report.findingByQid.get(qid);
              if (targetId) {
                return `<a class="backlog-qid-link" href="#${escapeHtml(targetId)}" data-jump-finding="${escapeHtml(targetId)}">${escapeHtml(qid)}</a>`;
              }
              return `<span class="backlog-qid-static">${escapeHtml(qid)}</span>`;
            })
            .join('')
        : `<span class="backlog-qid-static">${renderInlineMarkdown(row.questionRaw)}</span>`;

      const sevUpper = row.severity.toUpperCase();
      const sevClass =
        sevUpper.includes('CRITICAL')
          ? 'CRITICAL'
          : sevUpper.includes('HIGH')
            ? 'HIGH'
            : sevUpper.includes('MEDIUM')
              ? 'MEDIUM'
              : row.priority === 'RUNTIME_CHECK'
                ? 'RUNTIME_CHECK'
                : 'LOW';

      const areaText = row.areas.join(', ') || stripAllBackticks(row.areaRaw);
      const filesMarkup = renderBacklogTargetFiles(row.targetFiles);

      return `
        <article class="backlog-item">
          <div class="backlog-meta">
            <span class="backlog-priority tnum">${escapeHtml(priorityDisplay(row.priority))}</span>
            <span class="sev-pill" style="--pill-accent: ${severityTokenVar(sevClass)}; --pill-bg: ${severityTintVar(sevClass)};">${escapeHtml(formatBacklogSeverity(row.severity))}</span>
            <span class="meta-plain">${escapeHtml(row.exposureTier)}</span>
            <span class="meta-area">${escapeHtml(areaText)}</span>
            <span class="backlog-owasp-group tnum">${owaspLinks}</span>
            <span class="backlog-qid-group tnum">${qidLinks}</span>
          </div>
          <p class="backlog-action">${renderInlineMarkdown(row.recommendedAction)}</p>
          ${filesMarkup ? `<div class="backlog-files-row"><span class="backlog-files-label">Files</span><div class="backlog-files-list">${filesMarkup}</div></div>` : ''}
        </article>
      `;
    })
    .join('');

  return `
    <section class="section-block" id="section-backlog" aria-labelledby="heading-backlog">
      <div class="section-header-row">
        <h2 class="section-title" id="heading-backlog">Prioritized fix backlog</h2>
        <span class="section-count tnum">${report.backlogRows.length} prioritized workstreams</span>
      </div>
      <p class="section-lead">Ordered by severity and exposure tier (Production Runtime prioritized ahead of Build/CI Tooling and Local Dev/Automation). Select any question ID to jump directly to its finding card.</p>
      <div class="backlog-list">
        ${itemsHtml}
      </div>
    </section>
  `;
}

function renderFindingCard(f, category) {
  const fileChips = f.fileRefs.length
    ? `<div class="file-chip-list">${f.fileRefs
        .map(
          (ref) =>
            `<button type="button" class="file-chip" data-copy-ref="${escapeHtml(ref)}" title="Click to copy ${escapeHtml(ref)}"><code>${formatCodeTokenWithBreaks(ref)}</code><span class="copy-badge" aria-live="polite"></span></button>`
        )
        .join('')}</div>`
    : '';

  let fixesHtml = '';
  if (f.matchedFixes && f.matchedFixes.length > 0) {
    fixesHtml = f.matchedFixes
      .map((fix) => {
        const ids = fix.controlIds.length
          ? fix.controlIds.map((id) => `<code class="control-id">${escapeHtml(id)}</code>`).join(' ')
          : '';
        return `<div class="fix-item">${ids}<span>${renderInlineMarkdown(fix.guidance)}</span></div>`;
      })
      .join('');
  } else if (f.inlineOfficialFixes && f.inlineOfficialFixes.length > 0) {
    fixesHtml = `<div class="fix-item">${f.inlineOfficialFixes
      .map((id) => `<code class="control-id">${escapeHtml(id)}</code>`)
      .join(' ')}<span>See OWASP Top 10:2025 official prevention controls for ${escapeHtml(category.fullId)}.</span></div>`;
  } else {
    fixesHtml = `<div class="fix-item"><span>Review official OWASP ${escapeHtml(category.fullId)} prevention guidance for ${escapeHtml(f.area)}.</span></div>`;
  }

  const searchCorpus = [
    f.questionId,
    f.area,
    f.status,
    f.severity,
    f.exposureTier,
    category.fullId,
    category.title,
    f.question,
    f.evidence,
    f.impact,
    ...(f.matchedFixes || []).map((x) => `${x.controlIds.join(' ')} ${x.guidance}`),
  ]
    .join(' ')
    .toLowerCase();

  const badgeColor = severityTokenVar(f.filterSeverity);
  const badgeBg = severityTintVar(f.filterSeverity);

  return `
    <article
      class="finding-card"
      id="${escapeHtml(f.cardId)}"
      data-finding-card="1"
      data-severity="${escapeHtml(f.filterSeverity)}"
      data-raw-severity="${escapeHtml(f.severity)}"
      data-area="${escapeHtml(f.area)}"
      data-tier="${escapeHtml(f.exposureTier)}"
      data-category="${escapeHtml(category.id)}"
      data-search="${escapeHtml(searchCorpus)}"
    >
      <header class="finding-header">
        <div class="finding-id-group">
          <a class="finding-qid tnum" href="#${escapeHtml(f.cardId)}">${escapeHtml(f.questionId)}</a>
          <span class="sev-pill" style="--pill-accent: ${badgeColor}; --pill-bg: ${badgeBg};">${escapeHtml(severityLabel(f.filterSeverity))}</span>
          <span class="finding-meta-text">${escapeHtml(statusDisplay(f.status))}</span>
        </div>
        <div class="finding-meta-group">
          <span class="finding-meta-text">${escapeHtml(f.exposureTier)}</span>
          <span class="finding-meta-area">${escapeHtml(f.area)}</span>
        </div>
      </header>

      <div class="finding-grid">
        <div class="finding-row">
          <div class="finding-label">What</div>
          <div class="finding-content finding-what">${renderInlineMarkdown(f.question)}</div>
        </div>

        <div class="finding-row">
          <div class="finding-label">Where</div>
          <div class="finding-content">
            ${fileChips}
            <div class="finding-evidence">${renderEvidenceBlock(f.evidence)}</div>
          </div>
        </div>

        <div class="finding-row">
          <div class="finding-label">Why</div>
          <div class="finding-content finding-why">${renderInlineMarkdown(f.impact)}</div>
        </div>

        <div class="finding-row">
          <div class="finding-label">How to prevent</div>
          <div class="finding-content finding-prevent">
            ${fixesHtml}
            <div class="prevent-link-row">
              <a class="prevent-link" href="${escapeHtml(category.howToPreventUrl)}" target="_blank" rel="noopener noreferrer">
                <span>OWASP 2025 How to Prevent</span>
                ${renderExternalIconSvg()}
              </a>
            </div>
          </div>
        </div>
      </div>
    </article>
  `;
}

function renderAuditTrail(areaBlock) {
  if (!areaBlock.auditTrail.length) return '';

  const rows = areaBlock.auditTrail
    .map((entry) => {
      return `
        <tr>
          <td class="tnum"><span class="audit-qid">${escapeHtml(entry.questionId)}</span></td>
          <td><span class="audit-status-pill">${escapeHtml(auditStatusDisplay(entry.status))}</span></td>
          <td>${renderInlineMarkdown(entry.rationale)}</td>
        </tr>
      `;
    })
    .join('');

  return `
    <details class="audit-trail-details">
      <summary class="audit-summary">
        <span>Compact audit trail (${areaBlock.auditTrail.length} passed / N/A / resolved checks)</span>
      </summary>
      <div class="table-scroll">
        <table class="data-table audit-table">
          <thead>
            <tr>
              <th>Question ID</th>
              <th>Status</th>
              <th>Checked scope / rationale</th>
            </tr>
          </thead>
          <tbody>
            ${rows}
          </tbody>
        </table>
      </div>
    </details>
  `;
}

function renderCategorySections(report) {
  return report.categories
    .map((cat) => {
      const cStats = report.stats.byCategory[cat.id] || {
        triggered: 0,
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        runtimeCheck: 0,
      };

      const defaultOpen = cStats.critical > 0 || cStats.high > 0;

      const miniCounts = [
        cStats.critical > 0
          ? `<span class="mini-count" style="--pill-accent: var(--sev-critical); --pill-bg: var(--sev-critical-bg);">${cStats.critical} Critical</span>`
          : '',
        cStats.high > 0
          ? `<span class="mini-count" style="--pill-accent: var(--sev-high); --pill-bg: var(--sev-high-bg);">${cStats.high} High</span>`
          : '',
        cStats.medium > 0
          ? `<span class="mini-count" style="--pill-accent: var(--sev-medium); --pill-bg: var(--sev-medium-bg);">${cStats.medium} Medium</span>`
          : '',
        cStats.low > 0
          ? `<span class="mini-count" style="--pill-accent: var(--sev-low); --pill-bg: var(--sev-low-bg);">${cStats.low} Low</span>`
          : '',
        cStats.runtimeCheck > 0
          ? `<span class="mini-count" style="--pill-accent: var(--sev-runtime); --pill-bg: var(--sev-runtime-bg);">${cStats.runtimeCheck} Runtime check</span>`
          : '',
        cStats.triggered === 0
          ? `<span class="cat-zero-count">0 Triggered</span>`
          : '',
      ]
        .filter(Boolean)
        .join('');

      const areaBlocksHtml = cat.areas.length
        ? cat.areas
            .map((areaBlock) => {
              const cardsHtml = areaBlock.findings.length
                ? areaBlock.findings.map((f) => renderFindingCard(f, cat)).join('')
                : `<p class="area-clean-note">No triggered issues in <span class="area-name-mono">${escapeHtml(areaBlock.area)}</span> for ${escapeHtml(cat.fullId)}.</p>`;

              const auditHtml = renderAuditTrail(areaBlock);

              return `
                <div class="area-block" data-area-block="1" data-area="${escapeHtml(areaBlock.area)}" data-category="${escapeHtml(cat.id)}">
                  <div class="area-block-header">
                    <h3 class="area-heading">Area: <span class="area-name-mono">${escapeHtml(areaBlock.area)}</span></h3>
                    <span class="area-counts tnum">${areaBlock.findings.length} triggered, ${areaBlock.auditTrail.length} audit checks</span>
                  </div>
                  <div class="finding-stack">
                    ${cardsHtml}
                  </div>
                  ${auditHtml}
                </div>
              `;
            })
            .join('')
        : `<p class="area-clean-note">No applicable areas evaluated for ${escapeHtml(cat.fullId)}.</p>`;

      return `
        <details class="cat-accordion" id="cat-${escapeHtml(cat.id)}" data-category-section="1" data-category="${escapeHtml(cat.id)}"${defaultOpen ? ' open data-default-open="1"' : ''}>
          <summary class="cat-summary">
            <div class="cat-summary-left">
              ${renderChevronIconSvg()}
              <span class="category-code tnum">${escapeHtml(cat.fullId)}</span>
              <h2 class="category-title" id="cat-heading-${escapeHtml(cat.id)}">${escapeHtml(cat.title)}</h2>
              <div class="category-mini-counts tnum">${miniCounts}</div>
              <span class="cat-total-count tnum">${cStats.triggered} ${cStats.triggered === 1 ? 'finding' : 'findings'}</span>
            </div>
            <a class="btn-outline cat-prevent-link" href="${escapeHtml(cat.howToPreventUrl)}" target="_blank" rel="noopener noreferrer" data-stop-summary="1">
              <span>OWASP 2025 How to Prevent</span>
              ${renderExternalIconSvg()}
            </a>
          </summary>
          <div class="cat-accordion-body">
            ${areaBlocksHtml}
          </div>
        </details>
      `;
    })
    .join('');
}

function renderRepoAreasTab(report) {
  const presentAreas = report.areas.filter((a) => a.present);
  const absentAreas = report.areas.filter((a) => !a.present);

  const presentCardsHtml = presentAreas
    .map((area) => {
      const aStats = report.stats.byArea[area.id] || {
        triggered: 0,
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        runtimeCheck: 0,
        audit: 0,
      };

      const sevSummary = [
        aStats.critical > 0 ? `${aStats.critical} critical` : '',
        aStats.high > 0 ? `${aStats.high} high` : '',
        aStats.medium > 0 ? `${aStats.medium} medium` : '',
        aStats.low > 0 ? `${aStats.low} low` : '',
        aStats.runtimeCheck > 0 ? `${aStats.runtimeCheck} runtime check` : '',
      ]
        .filter(Boolean)
        .join(', ');

      return `
        <article class="area-detail-card">
          <div class="area-detail-head">
            <div class="area-detail-title-group">
              <div class="area-detail-id-row">
                <h3 class="area-detail-id">${escapeHtml(area.id)}</h3>
                <span class="area-detail-label">${escapeHtml(area.label)}</span>
                <span class="area-status-badge-present">Present</span>
              </div>
              <p class="area-detail-stats tnum">${aStats.triggered} triggered (${sevSummary || '0 issues'}), ${aStats.audit} audit checks</p>
            </div>
            <button type="button" class="btn-outline" data-area-jump="${escapeHtml(area.id)}">
              <span>View findings</span>
            </button>
          </div>

          <div class="area-detail-rows">
            <div class="area-detail-row">
              <div class="area-detail-key">Stack / Tech</div>
              <div class="area-detail-val area-stack">${renderInlineMarkdown(area.stack)}</div>
            </div>
            <div class="area-detail-row">
              <div class="area-detail-key">Scanned Globs</div>
              <div class="area-detail-val"><div class="glob-chip-list">${renderGlobsChips(area.paths)}</div></div>
            </div>
            <div class="area-detail-row">
              <div class="area-detail-key">Assigned OWASP</div>
              <div class="area-detail-val">${renderInlineMarkdown(area.assignedIds)}</div>
            </div>
          </div>
        </article>
      `;
    })
    .join('');

  const absentHtml = absentAreas.length
    ? `
      <div class="absent-areas-block">
        <h3 class="absent-areas-title">Not present in repository (${absentAreas.length})</h3>
        <div class="absent-areas-list">
          ${absentAreas
            .map(
              (a) => `
                <div class="absent-area-row">
                  <span class="absent-area-id">${escapeHtml(a.id)}</span>
                  <span class="absent-area-label">${escapeHtml(a.label)}</span>
                  <span class="absent-area-status">Not present</span>
                </div>
              `
            )
            .join('')}
        </div>
      </div>
    `
    : '';

  return `
    <section class="section-block" aria-labelledby="heading-repo-areas">
      <div class="section-header-row">
        <h2 class="section-title" id="heading-repo-areas">Canonical repository areas</h2>
        <span class="section-count tnum">${presentAreas.length} active of ${report.areas.length} scopes</span>
      </div>
      <p class="section-lead">Architecture inventory across the 7 canonical OWASP scan scopes. Select View findings on any active area to filter the detailed checklist.</p>
      <div class="area-detail-stack">
        ${presentCardsHtml}
      </div>
      ${absentHtml}
    </section>
  `;
}

function renderExtraSections(report) {
  if (!report.extraSections.length) return '';

  return report.extraSections
    .map((sec, idx) => {
      const blocks = [];
      let listItems = [];
      let isOrdered = false;

      const flushList = () => {
        if (listItems.length > 0) {
          const tag = isOrdered ? 'ol' : 'ul';
          blocks.push(`<${tag} class="extra-list">${listItems.join('')}</${tag}>`);
          listItems = [];
        }
      };

      for (let i = 0; i < sec.lines.length; i++) {
        const trimmed = sec.lines[i].trim();
        if (!trimmed || trimmed === '---') {
          flushList();
          continue;
        }
        if (trimmed.startsWith('|')) {
          flushList();
          const table = parseMarkdownTable(sec.lines, i);
          const ths = table.headers.map((h) => `<th>${renderInlineMarkdown(h)}</th>`).join('');
          const trs = table.rows
            .map(
              (r) =>
                `<tr>${r.map((cell) => `<td>${renderInlineMarkdown(cell)}</td>`).join('')}</tr>`
            )
            .join('');
          blocks.push(
            `<div class="table-scroll"><table class="data-table"><thead><tr>${ths}</tr></thead><tbody>${trs}</tbody></table></div>`
          );
          i = table.nextIndex - 1;
          continue;
        }

        const olMatch = trimmed.match(/^\d+\.\s+(.+)$/);
        const ulMatch = trimmed.match(/^-\s+(.+)$/);
        if (olMatch) {
          if (listItems.length && !isOrdered) flushList();
          isOrdered = true;
          listItems.push(`<li>${renderInlineMarkdown(olMatch[1])}</li>`);
        } else if (ulMatch) {
          if (listItems.length && isOrdered) flushList();
          isOrdered = false;
          listItems.push(`<li>${renderInlineMarkdown(ulMatch[1])}</li>`);
        } else {
          flushList();
          blocks.push(`<p class="extra-para">${renderInlineMarkdown(trimmed)}</p>`);
        }
      }
      flushList();

      return `
        <section class="section-block extra-section" id="section-extra-${idx}" aria-labelledby="heading-extra-${idx}">
          <h2 class="section-title" id="heading-extra-${idx}">${renderInlineMarkdown(sec.heading)}</h2>
          ${blocks.join('')}
        </section>
      `;
    })
    .join('');
}

function generateHtml(report) {
  const { meta, stats } = report;
  const presentAreas = report.areas.filter((a) => a.present);
  const areaOptions = presentAreas
    .map((a) => `<option value="${escapeHtml(a.id)}">${escapeHtml(a.id)}</option>`)
    .join('');
  const categoryOptions = report.categories
    .map(
      (c) =>
        `<option value="${escapeHtml(c.id)}">${escapeHtml(c.fullId)} ${escapeHtml(c.shortTitle)}</option>`
    )
    .join('');

  const execSummaryHtml = report.executiveSummaryParagraphs
    .map((p) => `<p class="exec-paragraph">${renderInlineMarkdown(p)}</p>`)
    .join('');

  const scorecardNotesHtml = report.scorecardNotes.length
    ? `<div class="scorecard-notes">${report.scorecardNotes
        .map((n) => `<p>${renderInlineMarkdown(n)}</p>`)
        .join('')}</div>`
    : '';

  const critHighTotal = stats.critical + stats.high;
  const metaDesc = `OWASP Top 10:2025 security audit dossier for ${meta.repoName}: ${stats.totalTriggered} triggered findings across ${stats.presentAreas} active repository areas, exposure tiers, and prioritized remediation backlog.`;

  return `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="description" content="${escapeHtml(metaDesc)}" />
  <title>${escapeHtml(meta.repoName)} - OWASP Top 10:2025 Security Audit Report</title>
  <script>
    document.documentElement.classList.add('has-tabs');
    try {
      var savedTheme = localStorage.getItem('owasp-report-theme');
      if (savedTheme === 'light' || savedTheme === 'dark') {
        document.documentElement.setAttribute('data-theme', savedTheme);
      }
    } catch (e) {}
  </script>
  <style>
    /* Hallmark: editorial security dossier | modes: light+dark | tokens-only */
    /* Hallmark · pre-emit critique: P5 H5 E5 S5 R5 V4 · weakest: V, dense audit dossier relies on stacked SVG bars and surface hierarchy over decorative tiles */

    :root {
      --font-sans: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      --font-serif: ui-serif, Georgia, Cambria, "Times New Roman", Times, serif;
      --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;

      color-scheme: dark light;

      /* Dark mode default tokens (per Hallmark dark-mode.md) */
      --paper: #11151B;
      --paper-2: #171D26;
      --paper-3: #1F2734;
      --ink: #EEF2F7;
      --ink-2: #C2CBD8;
      --muted: #98A5B8;
      --rule: #2A3342;
      --rule-strong: #3E4B5F;

      --color-paper: #11151B;
      --color-ink: #EEF2F7;
      --color-muted: #98A5B8;
      --color-rule: #2A3342;
      --color-accent: #2DD4BF;
      --color-accent-ink: #0B1418;
      --accent-soft: #122E2B;
      --color-focus: #5EEAD4;
      --highlight-bg: #2A2411;

      --sev-critical: #F87171;
      --sev-critical-bg: #38181D;
      --sev-high: #FB923C;
      --sev-high-bg: #382012;
      --sev-medium: #FBBF24;
      --sev-medium-bg: #332810;
      --sev-low: #38BDF8;
      --sev-low-bg: #122938;
      --sev-runtime: #818CF8;
      --sev-runtime-bg: #1E223A;
      --sev-pass: #4ADE80;
      --sev-pass-bg: #122D21;
      --sev-info: #94A3B8;
      --sev-info-bg: #1F2734;

      --tier-prod: #FB923C;
      --tier-build: #FBBF24;
      --tier-local: #38BDF8;

      --print-paper: #FCFCFA;
      --print-paper-2: #FCFCFA;
      --print-ink: #141820;
      --print-ink-2: #364050;
      --print-rule: #C8C4B8;
    }

    [data-theme="light"] {
      color-scheme: light;

      --paper: #F7F6F2;
      --paper-2: #FFFFFF;
      --paper-3: #ECEAE3;
      --ink: #141820;
      --ink-2: #364050;
      --muted: #556070;
      --rule: #DDD9CE;
      --rule-strong: #B8B2A4;

      --color-paper: #F7F6F2;
      --color-ink: #141820;
      --color-muted: #556070;
      --color-rule: #DDD9CE;
      --color-accent: #0F5C4D;
      --color-accent-ink: #F7F6F2;
      --accent-soft: #E4F2EE;
      --color-focus: #0F5C4D;
      --highlight-bg: #FEF3C7;

      --sev-critical: #9F1239;
      --sev-critical-bg: #FFE4E9;
      --sev-high: #9A3412;
      --sev-high-bg: #FFEDD5;
      --sev-medium: #854D0E;
      --sev-medium-bg: #FEF3C7;
      --sev-low: #0369A1;
      --sev-low-bg: #E0F2FE;
      --sev-runtime: #3730A3;
      --sev-runtime-bg: #E0E7FF;
      --sev-pass: #166534;
      --sev-pass-bg: #DCFCE7;
      --sev-info: #475569;
      --sev-info-bg: #ECEAE3;

      --tier-prod: #C2410C;
      --tier-build: #A16207;
      --tier-local: #0369A1;
    }

    [data-theme="dark"] {
      color-scheme: dark;

      --paper: #11151B;
      --paper-2: #171D26;
      --paper-3: #1F2734;
      --ink: #EEF2F7;
      --ink-2: #C2CBD8;
      --muted: #98A5B8;
      --rule: #2A3342;
      --rule-strong: #3E4B5F;

      --color-paper: #11151B;
      --color-ink: #EEF2F7;
      --color-muted: #98A5B8;
      --color-rule: #2A3342;
      --color-accent: #2DD4BF;
      --color-accent-ink: #0B1418;
      --accent-soft: #122E2B;
      --color-focus: #5EEAD4;
      --highlight-bg: #2A2411;

      --sev-critical: #F87171;
      --sev-critical-bg: #38181D;
      --sev-high: #FB923C;
      --sev-high-bg: #382012;
      --sev-medium: #FBBF24;
      --sev-medium-bg: #332810;
      --sev-low: #38BDF8;
      --sev-low-bg: #122938;
      --sev-runtime: #818CF8;
      --sev-runtime-bg: #1E223A;
      --sev-pass: #4ADE80;
      --sev-pass-bg: #122D21;
      --sev-info: #94A3B8;
      --sev-info-bg: #1F2734;

      --tier-prod: #FB923C;
      --tier-build: #FBBF24;
      --tier-local: #38BDF8;
    }

    *,
    *::before,
    *::after {
      box-sizing: border-box;
    }

    html {
      font-size: 17px;
      scrollbar-color: var(--rule-strong) var(--paper);
    }

    html,
    body {
      margin: 0;
      padding: 0;
      overflow-x: clip;
      background-color: var(--paper);
      color: var(--ink);
      font-family: var(--font-sans);
      font-size: 17px;
      font-weight: 400;
      line-height: 1.65;
      -webkit-font-smoothing: antialiased;
      caret-color: var(--color-accent);
    }

    ::selection {
      background-color: var(--color-accent);
      color: var(--color-accent-ink);
    }

    .tnum {
      font-variant-numeric: tabular-nums;
    }

    .sr-only {
      position: absolute;
      width: 1px;
      height: 1px;
      padding: 0;
      margin: -1px;
      overflow: hidden;
      clip: rect(0, 0, 0, 0);
      white-space: nowrap;
      border: 0;
    }

    a {
      color: var(--color-accent);
      text-decoration: underline;
      text-underline-offset: 2px;
      transition: color 140ms ease, opacity 140ms ease;
    }

    a:hover {
      opacity: 0.88;
    }

    button,
    input,
    select {
      font-family: var(--font-sans);
      font-size: inherit;
      color: inherit;
    }

    button:disabled,
    input:disabled,
    select:disabled {
      opacity: 0.5;
      cursor: not-allowed;
    }

    a:focus-visible,
    button:focus-visible,
    input:focus-visible,
    select:focus-visible,
    summary:focus-visible,
    [tabindex]:focus-visible {
      outline: 2px solid var(--color-focus);
      outline-offset: 2px;
    }

    code {
      font-family: var(--font-mono);
      font-size: 0.91rem;
      background-color: var(--paper-3);
      color: var(--ink);
      padding: 0 4px;
      border-radius: 4px;
      overflow-wrap: break-word;
    }

    .container {
      max-width: 1180px;
      margin-inline: auto;
      padding: 36px 28px 80px;
    }

    /* Top Dossier Header */
    .dossier-header {
      border-bottom: 1px solid var(--rule);
      padding-bottom: 24px;
      margin-bottom: 28px;
    }

    .dossier-top-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 20px;
    }

    .dossier-badges {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 12px;
    }

    .mode-badge {
      display: inline-flex;
      align-items: center;
      padding: 4px 12px;
      border-radius: 999px;
      font-size: 0.9rem;
      font-weight: 600;
      background-color: var(--accent-soft);
      color: var(--color-accent);
      white-space: nowrap;
    }

    .baseline-link {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      font-size: 0.94rem;
      font-weight: 500;
      color: var(--ink-2);
      text-decoration: none;
      white-space: nowrap;
    }

    .baseline-link:hover {
      color: var(--color-accent);
      text-decoration: underline;
      opacity: 1;
    }

    .header-actions {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 12px;
    }

    .btn-primary {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 8px 16px;
      border-radius: 6px;
      border: 1px solid var(--color-accent);
      background-color: var(--color-accent);
      color: var(--color-accent-ink);
      font-size: 0.94rem;
      font-weight: 600;
      cursor: pointer;
      text-decoration: none;
      white-space: nowrap;
      transition: opacity 140ms ease, transform 100ms ease;
    }

    .btn-primary:hover {
      opacity: 0.9;
    }

    .btn-primary:active,
    .btn-outline:active,
    .btn-ghost:active,
    .filter-pill:active,
    .file-chip:active {
      transform: translateY(1px);
    }

    [data-theme="dark"] .icon-sun {
      display: inline-block;
    }

    [data-theme="dark"] .icon-moon {
      display: none;
    }

    [data-theme="light"] .icon-sun {
      display: none;
    }

    [data-theme="light"] .icon-moon {
      display: inline-block;
    }

    .btn-outline {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 8px 16px;
      border-radius: 6px;
      border: 1px solid var(--rule-strong);
      background-color: transparent;
      color: var(--ink);
      font-size: 0.92rem;
      font-weight: 500;
      cursor: pointer;
      text-decoration: none;
      white-space: nowrap;
      transition: background-color 140ms ease, border-color 140ms ease, transform 100ms ease;
    }

    .btn-outline:hover {
      background-color: var(--paper-3);
      border-color: var(--ink-2);
      opacity: 1;
    }

    .dossier-title {
      margin: 0 0 16px;
      font-family: var(--font-serif);
      font-size: 2.25rem;
      font-weight: 700;
      line-height: 1.15;
      color: var(--ink);
      text-wrap: balance;
      overflow-wrap: break-word;
      min-width: 0;
    }

    .dossier-meta-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 12px 24px;
      padding-top: 16px;
      border-top: 1px solid var(--rule);
    }

    .meta-cell {
      display: flex;
      flex-direction: column;
      gap: 2px;
      min-width: 0;
    }

    .meta-key {
      font-size: 0.88rem;
      color: var(--muted);
      font-weight: 500;
    }

    .meta-val {
      font-size: 0.98rem;
      color: var(--ink);
      font-weight: 500;
      overflow-wrap: break-word;
    }

    .meta-mono {
      font-family: var(--font-mono);
      font-size: 0.94rem;
      color: var(--ink);
    }

    /* Compact KPI Hairline Grid */
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
      gap: 1px;
      background-color: var(--rule);
      border: 1px solid var(--rule);
      border-radius: 8px;
      overflow: hidden;
      margin: 0 0 28px;
    }

    .kpi-cell {
      background-color: var(--paper-2);
      color: var(--ink);
      padding: 16px 20px;
      display: flex;
      flex-direction: column;
      gap: 4px;
    }

    .kpi-label {
      font-size: 0.88rem;
      color: var(--muted);
      font-weight: 500;
    }

    .kpi-value {
      font-size: 2rem;
      font-weight: 700;
      line-height: 1.15;
      color: var(--ink);
      font-variant-numeric: tabular-nums;
    }

    .kpi-sub {
      font-size: 0.88rem;
      color: var(--muted);
    }

    /* Workspace Tab Bar */
    .workspace-tabs {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 4px 12px;
      border-bottom: 1px solid var(--rule);
      margin: 0 0 40px;
    }

    .tab-btn {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 12px 16px;
      margin-bottom: -1px;
      border: none;
      border-bottom: 2px solid transparent;
      background-color: transparent;
      color: var(--muted);
      font-size: 1rem;
      font-weight: 600;
      cursor: pointer;
      white-space: nowrap;
      transition: color 140ms ease, border-color 140ms ease;
    }

    .tab-btn:hover {
      color: var(--ink);
    }

    .tab-btn.is-active {
      color: var(--color-accent);
      border-bottom-color: var(--color-accent);
    }

    .tab-count {
      font-size: 0.88rem;
      font-weight: 600;
      color: var(--muted);
    }

    .tab-btn.is-active .tab-count {
      color: var(--color-accent);
    }

    html.has-tabs .tab-panel.is-tab-hidden {
      display: none;
    }

    /* Section Rhythm & Executive Summary */
    .section-block {
      margin-bottom: 48px;
    }

    .section-block:last-child {
      margin-bottom: 0;
    }

    .section-header-row {
      display: flex;
      flex-wrap: wrap;
      align-items: baseline;
      justify-content: space-between;
      gap: 8px 16px;
      margin-bottom: 12px;
    }

    .section-header-row .section-title {
      margin-bottom: 0;
    }

    .section-title {
      margin: 0 0 16px;
      font-family: var(--font-serif);
      font-size: 1.55rem;
      font-weight: 700;
      line-height: 1.25;
      color: var(--ink);
      text-wrap: balance;
      overflow-wrap: break-word;
      min-width: 0;
    }

    .section-count {
      font-size: 0.94rem;
      color: var(--muted);
    }

    .section-lead {
      margin: 0 0 24px;
      font-size: 0.98rem;
      color: var(--muted);
      max-width: 72ch;
      line-height: 1.65;
    }

    .exec-paragraph {
      margin: 0 0 16px;
      color: var(--ink-2);
      max-width: 70ch;
      font-size: 1.04rem;
      line-height: 1.7;
    }

    .scorecard-notes {
      margin-top: 20px;
      padding: 16px 20px;
      background-color: var(--paper-2);
      border: 1px solid var(--rule);
      border-radius: 8px;
      font-size: 0.94rem;
      color: var(--ink-2);
      max-width: 74ch;
    }

    .scorecard-notes p {
      margin: 0 0 8px;
      line-height: 1.65;
    }

    .scorecard-notes p:last-child {
      margin-bottom: 0;
    }

    /* Asymmetric 2-Column Visual Dossier Stage */
    .viz-stage {
      display: grid;
      grid-template-columns: minmax(0, 1.45fr) minmax(0, 1fr);
      gap: 28px;
      align-items: stretch;
    }

    @media (max-width: 960px) {
      .viz-stage {
        grid-template-columns: minmax(0, 1fr);
      }
    }

    .viz-card {
      background-color: var(--paper-2);
      color: var(--ink);
      border: 1px solid var(--rule);
      border-radius: 8px;
      padding: 28px;
      display: flex;
      flex-direction: column;
      gap: 24px;
      min-width: 0;
    }

    .viz-subsection {
      display: flex;
      flex-direction: column;
      gap: 16px;
      min-width: 0;
    }

    .viz-subsection-divider {
      padding-top: 24px;
      border-top: 1px solid var(--rule);
    }

    .viz-header {
      display: flex;
      flex-wrap: wrap;
      align-items: baseline;
      justify-content: space-between;
      gap: 8px 16px;
    }

    .viz-title {
      margin: 0;
      font-size: 1.16rem;
      font-weight: 600;
      line-height: 1.3;
      color: var(--ink);
    }

    .viz-subtitle {
      font-size: 0.9rem;
      color: var(--muted);
    }

    /* Severity Composition Stacked Horizontal Bar */
    .sev-stack-wrap {
      display: flex;
      flex-direction: column;
      gap: 8px;
    }

    .sev-stack-svg {
      display: block;
      width: 100%;
    }

    .sev-bar-seg.is-clickable {
      cursor: pointer;
      transition: opacity 140ms ease;
    }

    .sev-bar-seg.is-clickable:hover,
    .sev-bar-seg.is-clickable:focus-visible {
      opacity: 0.82;
    }

    .sev-readout {
      margin: 0;
      font-size: 0.92rem;
      color: var(--ink-2);
    }

    .sev-legend-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 8px;
    }

    @media (max-width: 600px) {
      .sev-legend-grid {
        grid-template-columns: minmax(0, 1fr);
      }
    }

    .sev-legend-item {
      display: grid;
      grid-template-columns: 12px minmax(0, 1fr) auto auto;
      align-items: center;
      gap: 8px;
      padding: 8px 12px;
      border-radius: 6px;
      border: 1px solid var(--rule);
      background-color: var(--paper);
      color: var(--ink);
      text-align: left;
      font-size: 0.92rem;
      white-space: nowrap;
      cursor: pointer;
      transition: border-color 140ms ease, background-color 140ms ease;
    }

    .sev-legend-item.is-static {
      cursor: default;
      background-color: transparent;
    }

    button.sev-legend-item:hover {
      border-color: var(--rule-strong);
      background-color: var(--paper-3);
    }

    button.sev-legend-item.is-active {
      border-color: var(--color-accent);
      background-color: var(--accent-soft);
    }

    .legend-swatch {
      width: 12px;
      height: 12px;
      border-radius: 2px;
      display: inline-block;
      flex-shrink: 0;
    }

    .legend-name {
      color: var(--ink-2);
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .legend-count {
      font-weight: 700;
      color: var(--ink);
    }

    .legend-pct {
      min-width: 48px;
      text-align: right;
      color: var(--muted);
    }

    /* OWASP Top 10:2025 Stacked Horizontal Bar Chart */
    .bar-chart-wrap {
      width: 100%;
    }

    .bar-chart-svg {
      display: block;
      height: auto;
    }

    .bar-row-link {
      text-decoration: none;
    }

    .bar-row-link:hover .bar-row-hit,
    .bar-row-link:focus-visible .bar-row-hit {
      fill: var(--paper-3);
    }

    .bar-axis-tick {
      font-size: 12px;
      fill: var(--muted);
    }

    .bar-id {
      font-size: 14px;
      font-weight: 700;
      fill: var(--ink);
    }

    .bar-name {
      font-size: 14px;
      fill: var(--ink-2);
    }

    .bar-total {
      font-size: 14px;
      font-weight: 700;
      fill: var(--ink);
    }

    /* Exposure Tiers & Compact 7-Area List */
    .tier-list {
      display: flex;
      flex-direction: column;
      gap: 12px;
    }

    .tier-row {
      display: flex;
      flex-direction: column;
      gap: 8px;
      padding: 12px 16px;
      border-radius: 6px;
      border: 1px solid var(--rule);
      background-color: var(--paper);
      color: var(--ink);
      font-size: 0.92rem;
      text-align: left;
      white-space: nowrap;
      cursor: pointer;
      transition: background-color 140ms ease, border-color 140ms ease;
    }

    .tier-row:hover {
      background-color: var(--paper-3);
      border-color: var(--rule-strong);
    }

    .tier-row.is-active {
      background-color: var(--accent-soft);
      border-color: var(--color-accent);
    }

    .tier-row-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      width: 100%;
    }

    .tier-row-label {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      min-width: 0;
    }

    .tier-name {
      color: var(--ink);
      font-weight: 500;
    }

    .tier-metrics {
      display: inline-flex;
      align-items: baseline;
      gap: 8px;
    }

    .tier-count {
      font-weight: 700;
      color: var(--ink);
    }

    .tier-pct {
      min-width: 48px;
      text-align: right;
      color: var(--muted);
    }

    .tier-bar-svg {
      display: block;
      width: 100%;
    }

    .arch-list {
      display: flex;
      flex-direction: column;
    }

    .arch-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 12px 8px;
      border: none;
      border-bottom: 1px solid var(--rule);
      background-color: transparent;
      color: var(--ink);
      text-align: left;
      min-width: 0;
    }

    .arch-row:last-child {
      border-bottom: none;
    }

    button.arch-row {
      cursor: pointer;
      white-space: nowrap;
      border-radius: 4px;
      transition: background-color 140ms ease;
    }

    button.arch-row:hover {
      background-color: var(--paper-3);
    }

    button.arch-row.is-active {
      background-color: var(--accent-soft);
    }

    .arch-row.is-absent {
      opacity: 0.72;
    }

    .arch-row-main {
      display: flex;
      flex-direction: column;
      gap: 2px;
      min-width: 0;
      flex: 1 1 auto;
    }

    .arch-row-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }

    .arch-id {
      font-family: var(--font-mono);
      font-size: 0.92rem;
      font-weight: 600;
      color: var(--ink);
    }

    .arch-status-present {
      font-size: 0.86rem;
      color: var(--sev-pass);
      font-weight: 600;
    }

    .arch-status-absent {
      font-size: 0.86rem;
      color: var(--muted);
    }

    .arch-stack {
      font-size: 0.88rem;
      color: var(--muted);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .arch-count-num {
      font-size: 0.96rem;
      font-weight: 700;
      color: var(--ink);
      padding-left: 8px;
      flex-shrink: 0;
    }

    .arch-count-muted {
      font-size: 0.9rem;
      color: var(--muted);
      padding-left: 8px;
      flex-shrink: 0;
    }

    /* Prioritized Fix Backlog: Airy Stacked Workstream Items */
    .backlog-list {
      display: flex;
      flex-direction: column;
    }

    .backlog-item {
      padding: 24px 0;
      border-bottom: 1px solid var(--rule);
      display: flex;
      flex-direction: column;
      gap: 12px;
      min-width: 0;
    }

    .backlog-item:first-child {
      border-top: 1px solid var(--rule);
    }

    .backlog-meta {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px 12px;
      min-width: 0;
    }

    .backlog-priority {
      font-family: var(--font-mono);
      font-size: 0.94rem;
      font-weight: 700;
      color: var(--ink);
    }

    .meta-plain {
      font-size: 0.92rem;
      color: var(--muted);
      font-weight: 500;
    }

    .meta-area {
      font-family: var(--font-mono);
      font-size: 0.9rem;
      color: var(--ink-2);
    }

    .meta-dot {
      color: var(--muted);
    }

    .backlog-owasp-group,
    .backlog-qid-group {
      display: inline-flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px 12px;
    }

    .backlog-owasp-link {
      font-family: var(--font-mono);
      font-size: 0.9rem;
      font-weight: 600;
      color: var(--color-accent);
      text-decoration: none;
    }

    .backlog-owasp-link:hover {
      text-decoration: underline;
    }

    .backlog-qid-link {
      font-family: var(--font-mono);
      font-size: 0.9rem;
      font-weight: 600;
      color: var(--color-accent);
      text-decoration: underline;
      text-underline-offset: 3px;
    }

    .backlog-qid-static {
      font-family: var(--font-mono);
      font-size: 0.9rem;
      color: var(--ink-2);
    }

    .backlog-action {
      margin: 0;
      font-size: 1.06rem;
      line-height: 1.65;
      color: var(--ink);
      max-width: 78ch;
      overflow-wrap: break-word;
    }

    .backlog-files-row {
      display: flex;
      flex-wrap: wrap;
      align-items: baseline;
      gap: 8px 12px;
      min-width: 0;
    }

    .backlog-files-label {
      font-size: 0.88rem;
      font-weight: 600;
      color: var(--muted);
      flex-shrink: 0;
    }

    .backlog-files-list {
      display: flex;
      flex-wrap: wrap;
      gap: 8px 12px;
      min-width: 0;
      flex: 1 1 280px;
    }

    .backlog-file-chip {
      display: inline-flex;
      align-items: center;
      max-width: 100%;
      font-size: 0.9rem;
      color: var(--ink-2);
    }

    .backlog-file-chip code {
      max-width: 100%;
      padding: 4px 8px;
      overflow-wrap: break-word;
    }

    /* Tables (Audit Trail & Extra Section Tables) */
    .table-scroll {
      width: 100%;
      overflow-x: auto;
      border: 1px solid var(--rule);
      border-radius: 6px;
    }

    .data-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.94rem;
      text-align: left;
    }

    .data-table th {
      background-color: var(--paper-3);
      color: var(--ink);
      font-weight: 600;
      padding: 12px 16px;
      border-bottom: 1px solid var(--rule);
      white-space: nowrap;
    }

    .data-table td {
      padding: 12px 16px;
      border-bottom: 1px solid var(--rule);
      vertical-align: top;
      color: var(--ink-2);
    }

    .data-table tbody tr:last-child td {
      border-bottom: none;
    }

    .data-table tbody tr:hover td {
      background-color: var(--paper-3);
    }

    /* Sticky Solid Interactive Filter & Search Bar (Tab 2) */
    .filter-bar {
      position: sticky;
      top: 0;
      z-index: 20;
      background-color: var(--paper);
      border-bottom: 1px solid var(--rule);
      padding: 16px 0 20px;
      margin: 0 0 28px;
    }

    .filter-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px 16px;
    }

    .filter-pills {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }

    .filter-pill {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 8px 16px;
      border-radius: 999px;
      border: 1px solid var(--rule-strong);
      background-color: var(--paper-2);
      color: var(--ink-2);
      font-size: 0.92rem;
      font-weight: 500;
      cursor: pointer;
      white-space: nowrap;
      transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease, transform 100ms ease;
    }

    .filter-pill:hover {
      background-color: var(--paper-3);
      color: var(--ink);
    }

    .filter-pill.is-active {
      background-color: var(--ink);
      border-color: var(--ink);
      color: var(--paper);
    }

    .filter-controls-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 12px;
      margin-top: 12px;
    }

    .filter-select,
    .filter-search {
      padding: 8px 12px;
      border-radius: 6px;
      border: 1px solid var(--rule-strong);
      background-color: var(--paper-2);
      color: var(--ink);
      font-size: 0.94rem;
    }

    .filter-search {
      flex: 1 1 260px;
      min-width: 200px;
    }

    .filter-status-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-top: 12px;
      font-size: 0.92rem;
      color: var(--muted);
    }

    .filter-actions-right {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }

    .btn-ghost {
      padding: 8px 12px;
      border-radius: 6px;
      border: 1px solid var(--rule);
      background-color: var(--paper-2);
      color: var(--ink-2);
      font-size: 0.9rem;
      font-weight: 500;
      cursor: pointer;
      white-space: nowrap;
      transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease;
    }

    .btn-ghost:hover {
      background-color: var(--paper-3);
      border-color: var(--rule-strong);
      color: var(--ink);
    }

    .empty-filter-state {
      display: none;
      padding: 40px 28px;
      text-align: center;
      background-color: var(--paper-2);
      color: var(--ink);
      border: 1px solid var(--rule);
      border-radius: 8px;
      margin-bottom: 32px;
    }

    .empty-filter-state.is-visible {
      display: block;
    }

    .empty-filter-state p {
      margin: 0 0 16px;
      color: var(--ink-2);
    }

    /* Collapsible OWASP Category Accordions (Tab 2) */
    .cat-accordion {
      border-top: 1px solid var(--rule-strong);
      padding: 20px 0;
      scroll-margin-top: 168px;
    }

    .cat-accordion:first-of-type {
      border-top: none;
      padding-top: 4px;
    }

    .cat-accordion.is-hidden,
    .area-block.is-hidden,
    .finding-card.is-hidden {
      display: none;
    }

    .cat-summary {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px 20px;
      cursor: pointer;
      list-style: none;
      padding: 8px 4px;
      border-radius: 6px;
      transition: background-color 140ms ease;
    }

    .cat-summary::-webkit-details-marker {
      display: none;
    }

    .cat-summary:hover {
      background-color: var(--paper-2);
    }

    .cat-summary-left {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 12px 16px;
      min-width: 0;
      flex: 1 1 360px;
    }

    .icon-chevron {
      color: var(--muted);
      flex-shrink: 0;
      transition: transform 160ms ease, color 160ms ease;
    }

    .cat-accordion[open] > .cat-summary .icon-chevron {
      transform: rotate(90deg);
      color: var(--ink);
    }

    .category-code {
      font-family: var(--font-mono);
      font-size: 1.05rem;
      font-weight: 700;
      color: var(--ink);
    }

    .category-title {
      margin: 0;
      font-family: var(--font-serif);
      font-size: 1.38rem;
      font-weight: 700;
      line-height: 1.25;
      color: var(--ink);
      overflow-wrap: break-word;
      min-width: 0;
    }

    .category-mini-counts {
      display: inline-flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }

    .cat-total-count {
      font-size: 0.9rem;
      color: var(--muted);
    }

    .cat-zero-count {
      font-size: 0.88rem;
      color: var(--sev-pass);
      font-weight: 600;
    }

    .cat-accordion-body {
      padding-top: 20px;
    }

    /* ONLY severity gets a strong colored pill */
    .mini-count,
    .sev-pill {
      display: inline-flex;
      align-items: center;
      padding: 4px 12px;
      border-radius: 4px;
      font-size: 0.88rem;
      font-weight: 600;
      color: var(--pill-accent);
      background-color: var(--pill-bg);
      white-space: nowrap;
    }

    .area-block {
      margin-bottom: 32px;
    }

    .area-block:last-child {
      margin-bottom: 8px;
    }

    .area-block-header {
      display: flex;
      flex-wrap: wrap;
      align-items: baseline;
      justify-content: space-between;
      gap: 8px;
      margin: 0 0 16px;
      padding-bottom: 8px;
      border-bottom: 1px solid var(--rule);
    }

    .area-heading {
      margin: 0;
      font-size: 1.12rem;
      font-weight: 600;
      color: var(--ink);
    }

    .area-name-mono {
      font-family: var(--font-mono);
      font-size: 1.02rem;
      color: var(--ink);
    }

    .area-counts {
      font-size: 0.9rem;
      color: var(--muted);
    }

    .area-clean-note {
      margin: 0 0 16px;
      font-size: 0.94rem;
      color: var(--muted);
    }

    .finding-stack {
      display: flex;
      flex-direction: column;
      gap: 20px;
    }

    /* Calm, Airy Finding Card */
    .finding-card {
      background-color: var(--paper-2);
      color: var(--ink);
      border: 1px solid var(--rule);
      border-radius: 8px;
      padding: 28px 32px;
      scroll-margin-top: 176px;
      transition: background-color 180ms ease, border-color 180ms ease;
    }

    @media (max-width: 640px) {
      .finding-card {
        padding: 20px;
      }
    }

    .finding-card.is-highlighted {
      background-color: var(--highlight-bg);
      border-color: var(--color-accent);
      color: var(--ink);
    }

    .finding-header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px 16px;
      padding-bottom: 16px;
      margin-bottom: 20px;
      border-bottom: 1px solid var(--rule);
    }

    .finding-id-group,
    .finding-meta-group {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px 12px;
    }

    .finding-qid {
      font-family: var(--font-mono);
      font-size: 1rem;
      font-weight: 700;
      color: var(--ink);
      text-decoration: none;
    }

    .finding-qid:hover {
      color: var(--color-accent);
      text-decoration: underline;
    }

    .finding-meta-text {
      font-size: 0.92rem;
      font-weight: 500;
      color: var(--muted);
    }

    .finding-meta-area {
      font-family: var(--font-mono);
      font-size: 0.9rem;
      color: var(--ink-2);
    }

    .finding-grid {
      display: flex;
      flex-direction: column;
      gap: 16px;
    }

    .finding-row {
      display: flex;
      flex-direction: column;
      gap: 8px;
      padding-top: 16px;
      border-top: 1px solid var(--rule);
    }

    .finding-row:first-child {
      padding-top: 0;
      border-top: none;
    }

    .finding-label {
      font-size: 0.88rem;
      font-weight: 600;
      color: var(--muted);
    }

    .finding-content {
      min-width: 0;
      color: var(--ink-2);
      font-size: 1.02rem;
      line-height: 1.65;
      max-width: 74ch;
    }

    .finding-what {
      font-size: 1.18rem;
      font-weight: 600;
      color: var(--ink);
      line-height: 1.48;
      max-width: 74ch;
    }

    .file-chip-list {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 12px;
    }

    .file-chip {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      max-width: 100%;
      padding: 4px 12px;
      background-color: var(--paper-3);
      border: 1px solid var(--rule);
      border-radius: 4px;
      color: var(--ink);
      cursor: pointer;
      white-space: normal;
      text-align: left;
      transition: border-color 140ms ease, background-color 140ms ease, transform 100ms ease;
    }

    .file-chip:hover {
      border-color: var(--rule-strong);
      background-color: var(--paper);
    }

    .file-chip code {
      background-color: transparent;
      padding: 0;
      font-size: 0.9rem;
      overflow-wrap: break-word;
    }

    .file-chip.is-copied {
      border-color: var(--color-accent);
      background-color: var(--accent-soft);
    }

    .copy-badge {
      font-size: 0.84rem;
      font-weight: 600;
      color: var(--color-accent);
    }

    .evidence-prose {
      margin: 0 0 8px;
      max-width: 74ch;
    }

    .evidence-prose:last-child {
      margin-bottom: 0;
    }

    .evidence-sublist {
      margin: 8px 0 0;
      padding-left: 20px;
    }

    .evidence-sublist li {
      margin-bottom: 4px;
    }

    .finding-prevent {
      display: flex;
      flex-direction: column;
      gap: 12px;
    }

    .fix-item {
      display: flex;
      flex-wrap: wrap;
      align-items: baseline;
      gap: 8px;
    }

    .control-id {
      font-weight: 700;
      color: var(--color-accent);
      background-color: var(--accent-soft);
      padding: 0 8px;
    }

    .prevent-link-row {
      margin-top: 4px;
    }

    .prevent-link {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      font-size: 0.94rem;
      font-weight: 600;
      white-space: nowrap;
    }

    /* Compact Audit Trail */
    .audit-trail-details {
      margin-top: 16px;
      border: 1px solid var(--rule);
      border-radius: 6px;
      background-color: var(--paper-2);
      color: var(--ink);
      padding: 12px 16px;
    }

    .audit-summary {
      cursor: pointer;
      font-size: 0.94rem;
      font-weight: 500;
      color: var(--ink-2);
    }

    .audit-trail-details[open] .audit-summary {
      margin-bottom: 12px;
    }

    .audit-table {
      background-color: var(--paper-2);
    }

    .audit-qid {
      font-family: var(--font-mono);
      font-size: 0.92rem;
      color: var(--ink);
    }

    .audit-status-pill {
      font-size: 0.92rem;
      font-weight: 600;
      color: var(--sev-pass);
      white-space: nowrap;
    }

    /* Tab 3: Repo Areas Architectural View */
    .area-detail-stack {
      display: flex;
      flex-direction: column;
      gap: 20px;
    }

    .area-detail-card {
      background-color: var(--paper-2);
      color: var(--ink);
      border: 1px solid var(--rule);
      border-radius: 8px;
      padding: 24px 28px;
      display: flex;
      flex-direction: column;
      gap: 20px;
      min-width: 0;
    }

    .area-detail-head {
      display: flex;
      flex-wrap: wrap;
      align-items: flex-start;
      justify-content: space-between;
      gap: 12px 20px;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--rule);
    }

    .area-detail-title-group {
      display: flex;
      flex-direction: column;
      gap: 4px;
      min-width: 0;
    }

    .area-detail-id-row {
      display: flex;
      flex-wrap: wrap;
      align-items: baseline;
      gap: 12px 16px;
    }

    .area-detail-id {
      margin: 0;
      font-family: var(--font-mono);
      font-size: 1.2rem;
      font-weight: 700;
      color: var(--ink);
    }

    .area-detail-label {
      font-size: 1rem;
      font-weight: 500;
      color: var(--ink-2);
    }

    .area-status-badge-present {
      font-size: 0.88rem;
      font-weight: 600;
      color: var(--sev-pass);
    }

    .area-detail-stats {
      margin: 0;
      font-size: 0.92rem;
      color: var(--muted);
    }

    .area-detail-rows {
      display: flex;
      flex-direction: column;
      gap: 16px;
    }

    .area-detail-row {
      display: grid;
      grid-template-columns: 150px minmax(0, 1fr);
      gap: 8px 20px;
      align-items: baseline;
    }

    @media (max-width: 720px) {
      .area-detail-row {
        grid-template-columns: minmax(0, 1fr);
        gap: 4px;
      }
    }

    .area-detail-key {
      font-size: 0.88rem;
      font-weight: 600;
      color: var(--muted);
    }

    .area-detail-val {
      font-size: 0.98rem;
      color: var(--ink-2);
      min-width: 0;
      line-height: 1.6;
    }

    .glob-chip-list {
      display: flex;
      flex-wrap: wrap;
      gap: 8px 12px;
    }

    .glob-chip {
      display: inline-flex;
      max-width: 100%;
    }

    .glob-chip code {
      max-width: 100%;
      overflow-wrap: break-word;
    }

    .absent-areas-block {
      margin-top: 32px;
      padding-top: 24px;
      border-top: 1px solid var(--rule);
    }

    .absent-areas-title {
      margin: 0 0 12px;
      font-size: 1.05rem;
      font-weight: 600;
      color: var(--ink-2);
    }

    .absent-areas-list {
      display: flex;
      flex-direction: column;
    }

    .absent-area-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 12px 20px;
      padding: 12px 0;
      border-bottom: 1px solid var(--rule);
    }

    .absent-area-row:last-child {
      border-bottom: none;
    }

    .absent-area-id {
      font-family: var(--font-mono);
      font-size: 0.96rem;
      font-weight: 600;
      color: var(--ink-2);
      min-width: 180px;
    }

    .absent-area-label {
      font-size: 0.96rem;
      color: var(--muted);
      flex: 1 1 200px;
    }

    .absent-area-status {
      font-size: 0.9rem;
      color: var(--muted);
    }

    /* Extra Section (e.g. Section 5) */
    .extra-section {
      margin-top: 48px;
      padding-top: 32px;
      border-top: 1px solid var(--rule-strong);
    }

    .extra-list {
      margin: 0 0 16px;
      padding-left: 24px;
      color: var(--ink-2);
      max-width: 72ch;
      line-height: 1.68;
    }

    .extra-list li {
      margin-bottom: 12px;
    }

    .extra-para {
      margin: 0 0 16px;
      color: var(--ink-2);
      max-width: 72ch;
      line-height: 1.68;
    }

    /* Reduced motion */
    @media (prefers-reduced-motion: reduce) {
      *,
      *::before,
      *::after {
        transition-duration: 0.01ms !important;
        animation-duration: 0.01ms !important;
        scroll-behavior: auto !important;
      }
    }

    /* Print / PDF styles */
    @media print {
      html,
      body {
        background-color: var(--print-paper);
        color: var(--print-ink);
        font-size: 11pt;
      }

      html.has-tabs .tab-panel,
      html.has-tabs .tab-panel.is-tab-hidden {
        display: block !important;
      }

      .viz-card,
      .finding-card,
      .area-detail-card,
      .kpi-cell,
      .scorecard-notes,
      .data-table th,
      .data-table td {
        background-color: var(--print-paper-2);
        color: var(--print-ink);
        border-color: var(--print-rule);
      }

      .container {
        max-width: 100%;
        padding: 0;
      }

      .header-actions,
      .workspace-tabs,
      .filter-bar {
        display: none !important;
      }

      .finding-card,
      .viz-card,
      .area-detail-card,
      .backlog-item {
        break-inside: avoid;
      }

      .cat-accordion {
        border-top: 1px solid var(--print-rule);
      }

      a {
        color: var(--print-ink);
        text-decoration: none;
      }
    }
  </style>
</head>
<body>
  <div class="container">
    <header class="dossier-header">
      <div class="dossier-top-bar">
        <div class="dossier-badges">
          <span class="mode-badge">${escapeHtml(meta.scannerMode)}</span>
          <a class="baseline-link" href="${escapeHtml(meta.baselineUrl)}" target="_blank" rel="noopener noreferrer">
            <span>OWASP Top 10:2025 Baseline</span>
            ${renderExternalIconSvg()}
          </a>
        </div>
        <div class="header-actions">
          <button type="button" class="btn-primary" id="theme-toggle" aria-pressed="true">
            ${renderSunIconSvg()}${renderMoonIconSvg()}<span id="theme-toggle-label">Switch to Light</span>
          </button>
          <button type="button" class="btn-outline" id="print-btn">
            ${renderPrintIconSvg()}<span>Print / PDF</span>
          </button>
        </div>
      </div>

      <h1 class="dossier-title">${escapeHtml(meta.title)}</h1>

      <div class="dossier-meta-grid">
        <div class="meta-cell">
          <span class="meta-key">Repository</span>
          <span class="meta-val"><span class="meta-mono">${escapeHtml(meta.repoName)}</span>${meta.repoPath ? ` <span class="meta-key">${escapeHtml(meta.repoPath)}</span>` : ''}</span>
        </div>
        <div class="meta-cell">
          <span class="meta-key">Branch / Commit</span>
          <span class="meta-val"><span class="meta-mono">${escapeHtml(meta.branchCommit || 'N/A')}</span></span>
        </div>
        <div class="meta-cell">
          <span class="meta-key">Scan Date</span>
          <span class="meta-val tnum">${escapeHtml(meta.scanDate || 'N/A')}</span>
        </div>
        <div class="meta-cell">
          <span class="meta-key">Detected Areas</span>
          <span class="meta-val tnum">${stats.presentAreas} / ${stats.totalAreas} active</span>
        </div>
      </div>
    </header>

    <div class="kpi-grid" aria-label="Audit summary metrics">
      <div class="kpi-cell">
        <span class="kpi-label">Total evaluations</span>
        <span class="kpi-value tnum">${stats.totalEvaluations}</span>
        <span class="kpi-sub tnum">${stats.totalTriggered} triggered, ${stats.auditTotal} trail</span>
      </div>
      <div class="kpi-cell">
        <span class="kpi-label">Triggered issues</span>
        <span class="kpi-value tnum">${stats.totalTriggered}</span>
        <span class="kpi-sub tnum">Across 10 categories</span>
      </div>
      <div class="kpi-cell">
        <span class="kpi-label">Critical / High</span>
        <span class="kpi-value tnum" style="color: ${critHighTotal > 0 ? 'var(--sev-high)' : 'var(--ink)'};">${critHighTotal}</span>
        <span class="kpi-sub tnum">${stats.critical} critical, ${stats.high} high</span>
      </div>
      <div class="kpi-cell">
        <span class="kpi-label">Runtime checks</span>
        <span class="kpi-value tnum" style="color: var(--sev-runtime);">${stats.runtimeCheck}</span>
        <span class="kpi-sub">Needs live verification</span>
      </div>
      <div class="kpi-cell">
        <span class="kpi-label">Passed / N/A</span>
        <span class="kpi-value tnum" style="color: var(--sev-pass);">${stats.auditTotal}</span>
        <span class="kpi-sub tnum">${stats.auditPass} pass, ${stats.auditNa} N/A${stats.auditResolved > 0 ? `, ${stats.auditResolved} resolved` : ''}</span>
      </div>
      <div class="kpi-cell">
        <span class="kpi-label">Detected areas</span>
        <span class="kpi-value tnum">${stats.presentAreas} / ${stats.totalAreas}</span>
        <span class="kpi-sub">Canonical repo scopes</span>
      </div>
    </div>

    <nav class="workspace-tabs" role="tablist" aria-label="Report sections">
      <button type="button" class="tab-btn is-active" id="tab-btn-overview" role="tab" aria-selected="true" aria-controls="panel-overview" data-tab-btn="overview">
        <span>Overview &amp; Backlog</span>
      </button>
      <button type="button" class="tab-btn" id="tab-btn-findings" role="tab" aria-selected="false" aria-controls="panel-findings" data-tab-btn="findings">
        <span>Findings by OWASP Top 10</span>
        <span class="tab-count tnum">(${stats.totalTriggered})</span>
      </button>
      <button type="button" class="tab-btn" id="tab-btn-areas" role="tab" aria-selected="false" aria-controls="panel-areas" data-tab-btn="areas">
        <span>Repo Areas</span>
        <span class="tab-count tnum">(${stats.presentAreas} / ${stats.totalAreas})</span>
      </button>
    </nav>

    <div class="tab-panel" id="panel-overview" role="tabpanel" aria-labelledby="tab-btn-overview" data-tab-panel="overview">
      <section class="section-block" aria-labelledby="heading-exec">
        <h2 class="section-title" id="heading-exec">Executive Summary</h2>
        ${execSummaryHtml}
        ${scorecardNotesHtml}
      </section>

      ${renderRiskOverviewStage(report)}

      ${renderBacklogWorkstreams(report)}

      ${renderExtraSections(report)}
    </div>

    <div class="tab-panel is-tab-hidden" id="panel-findings" role="tabpanel" aria-labelledby="tab-btn-findings" data-tab-panel="findings">
      <div class="filter-bar" id="findings-filter-bar" role="region" aria-label="Filter findings">
        <div class="filter-row">
          <div class="filter-pills" id="severity-pills">
            <button type="button" class="filter-pill is-active" data-sev-pill="all">All <span class="tnum">(${stats.totalTriggered})</span></button>
            <button type="button" class="filter-pill" data-sev-pill="CRITICAL">Critical <span class="tnum">(${stats.critical})</span></button>
            <button type="button" class="filter-pill" data-sev-pill="HIGH">High <span class="tnum">(${stats.high})</span></button>
            <button type="button" class="filter-pill" data-sev-pill="MEDIUM">Medium <span class="tnum">(${stats.medium})</span></button>
            <button type="button" class="filter-pill" data-sev-pill="LOW">Low <span class="tnum">(${stats.low})</span></button>
            <button type="button" class="filter-pill" data-sev-pill="RUNTIME_CHECK">Runtime check <span class="tnum">(${stats.runtimeCheck})</span></button>
            ${stats.infoTriggered > 0 ? `<button type="button" class="filter-pill" data-sev-pill="INFO">Info <span class="tnum">(${stats.infoTriggered})</span></button>` : ''}
          </div>
        </div>
        <div class="filter-controls-row">
          <select id="filter-area" class="filter-select" aria-label="Filter by repo area">
            <option value="all">All repo areas</option>
            ${areaOptions}
          </select>
          <select id="filter-tier" class="filter-select" aria-label="Filter by exposure tier">
            <option value="all">All exposure tiers</option>
            ${EXPOSURE_TIERS.map((t) => `<option value="${escapeHtml(t)}">${escapeHtml(t)}</option>`).join('')}
          </select>
          <select id="filter-category" class="filter-select" aria-label="Filter by OWASP category">
            <option value="all">All OWASP categories</option>
            ${categoryOptions}
          </select>
          <input id="filter-search" class="filter-search" type="search" placeholder="Search question ID, file path, evidence, impact, or fix..." aria-label="Search findings" />
        </div>
        <div class="filter-status-bar">
          <span id="visible-counter" class="tnum">Showing ${stats.totalTriggered} of ${stats.totalTriggered} findings</span>
          <div class="filter-actions-right">
            <button type="button" class="btn-ghost" id="toggle-categories-btn">Expand all</button>
            <button type="button" class="btn-ghost" id="toggle-audits-btn">Expand audit trails</button>
            <button type="button" class="btn-ghost" id="reset-filters-btn">Reset</button>
          </div>
        </div>
      </div>

      <div class="empty-filter-state" id="empty-filter-state">
        <p>No findings match the active filters.</p>
        <button type="button" class="btn-outline" id="empty-reset-btn">Reset filters</button>
      </div>

      <main id="findings-root">
        ${renderCategorySections(report)}
      </main>
    </div>

    <div class="tab-panel is-tab-hidden" id="panel-areas" role="tabpanel" aria-labelledby="tab-btn-areas" data-tab-panel="areas">
      ${renderRepoAreasTab(report)}
    </div>
  </div>

  <script>
    (() => {
      const root = document.documentElement;
      const themeBtn = document.getElementById('theme-toggle');
      const themeLabel = document.getElementById('theme-toggle-label');
      const printBtn = document.getElementById('print-btn');

      const applyTheme = (theme) => {
        root.setAttribute('data-theme', theme);
        if (themeBtn) {
          const isDark = theme === 'dark';
          if (themeLabel) {
            themeLabel.textContent = isDark ? 'Switch to Light' : 'Switch to Dark';
          }
          themeBtn.setAttribute('aria-pressed', String(isDark));
        }
      };

      const initialTheme = root.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
      applyTheme(initialTheme);

      if (themeBtn) {
        themeBtn.addEventListener('click', () => {
          const next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
          applyTheme(next);
          try {
            localStorage.setItem('owasp-report-theme', next);
          } catch {}
        });
      }

      if (printBtn) {
        printBtn.addEventListener('click', () => window.print());
      }

      // Workspace Tabs
      const tabButtons = Array.from(document.querySelectorAll('[data-tab-btn]'));
      const tabPanels = Array.from(document.querySelectorAll('[data-tab-panel]'));
      let activeTab = 'overview';

      const switchTab = (tabId, scrollTarget) => {
        activeTab = tabId;
        tabButtons.forEach((btn) => {
          const isTarget = btn.getAttribute('data-tab-btn') === tabId;
          btn.classList.toggle('is-active', isTarget);
          btn.setAttribute('aria-selected', String(isTarget));
        });
        tabPanels.forEach((panel) => {
          const isTarget = panel.getAttribute('data-tab-panel') === tabId;
          panel.classList.toggle('is-tab-hidden', !isTarget);
        });
        if (scrollTarget) {
          const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
          scrollTarget.scrollIntoView({ behavior: reduced ? 'auto' : 'smooth', block: 'start' });
        }
      };

      tabButtons.forEach((btn) => {
        btn.addEventListener('click', () => {
          const id = btn.getAttribute('data-tab-btn');
          if (id) switchTab(id);
        });
      });

      const state = {
        severity: 'all',
        area: 'all',
        tier: 'all',
        category: 'all',
        query: '',
      };

      const cards = Array.from(document.querySelectorAll('[data-finding-card="1"]'));
      const areaBlocks = Array.from(document.querySelectorAll('[data-area-block="1"]'));
      const categorySections = Array.from(document.querySelectorAll('[data-category-section="1"]'));
      const sevPills = Array.from(document.querySelectorAll('[data-sev-pill]'));
      const sevLegendBtns = Array.from(document.querySelectorAll('button[data-sev-legend]'));
      const areaSelect = document.getElementById('filter-area');
      const tierSelect = document.getElementById('filter-tier');
      const catSelect = document.getElementById('filter-category');
      const searchInput = document.getElementById('filter-search');
      const counterEl = document.getElementById('visible-counter');
      const emptyEl = document.getElementById('empty-filter-state');
      const resetBtn = document.getElementById('reset-filters-btn');
      const emptyResetBtn = document.getElementById('empty-reset-btn');
      const toggleCatsBtn = document.getElementById('toggle-categories-btn');
      const toggleAuditsBtn = document.getElementById('toggle-audits-btn');
      const filterBarEl = document.getElementById('findings-filter-bar');

      const totalCount = cards.length;

      const syncCategoryToggleLabel = () => {
        if (!toggleCatsBtn) return;
        const visibleCats = categorySections.filter((s) => !s.classList.contains('is-hidden'));
        const allOpen = visibleCats.length > 0 && visibleCats.every((s) => s.open);
        toggleCatsBtn.textContent = allOpen ? 'Collapse all' : 'Expand all';
      };

      const syncUiControls = () => {
        sevPills.forEach((btn) => {
          btn.classList.toggle('is-active', btn.getAttribute('data-sev-pill') === state.severity);
        });
        sevLegendBtns.forEach((btn) => {
          btn.classList.toggle('is-active', btn.getAttribute('data-sev-legend') === state.severity);
        });
        if (areaSelect) areaSelect.value = state.area;
        if (tierSelect) tierSelect.value = state.tier;
        if (catSelect) catSelect.value = state.category;
        if (searchInput && searchInput.value !== state.query) searchInput.value = state.query;

        document.querySelectorAll('[data-filter-trigger="area"]').forEach((btn) => {
          btn.classList.toggle('is-active', btn.getAttribute('data-filter-value') === state.area);
        });
        document.querySelectorAll('[data-filter-trigger="tier"]').forEach((btn) => {
          btn.classList.toggle('is-active', btn.getAttribute('data-filter-value') === state.tier);
        });
        syncCategoryToggleLabel();
      };

      const applyFilters = () => {
        const q = state.query.trim().toLowerCase();
        const isDefault =
          state.severity === 'all' &&
          state.area === 'all' &&
          state.tier === 'all' &&
          state.category === 'all' &&
          q === '';

        let visible = 0;
        const visibleByAreaKey = new Map();
        const visibleByCat = new Map();

        cards.forEach((card) => {
          const sev = card.getAttribute('data-severity') || '';
          const area = card.getAttribute('data-area') || '';
          const tier = card.getAttribute('data-tier') || '';
          const cat = card.getAttribute('data-category') || '';
          const corpus = card.getAttribute('data-search') || '';

          const match =
            (state.severity === 'all' || sev === state.severity) &&
            (state.area === 'all' || area === state.area) &&
            (state.tier === 'all' || tier === state.tier) &&
            (state.category === 'all' || cat === state.category) &&
            (q === '' || corpus.includes(q));

          card.classList.toggle('is-hidden', !match);
          if (match) {
            visible++;
            const ak = cat + ':' + area;
            visibleByAreaKey.set(ak, (visibleByAreaKey.get(ak) || 0) + 1);
            visibleByCat.set(cat, (visibleByCat.get(cat) || 0) + 1);
          }
        });

        areaBlocks.forEach((block) => {
          const area = block.getAttribute('data-area') || '';
          const cat = block.getAttribute('data-category') || '';
          const ak = cat + ':' + area;
          const areaMatchesDropdown = state.area === 'all' || area === state.area;
          const hasVisibleCards = (visibleByAreaKey.get(ak) || 0) > 0;
          const showBlock = isDefault ? true : areaMatchesDropdown && hasVisibleCards;
          block.classList.toggle('is-hidden', !showBlock);
        });

        categorySections.forEach((sec) => {
          const cat = sec.getAttribute('data-category') || '';
          const catMatchesDropdown = state.category === 'all' || cat === state.category;
          const hasVisibleCards = (visibleByCat.get(cat) || 0) > 0;
          const showCat = isDefault ? true : catMatchesDropdown && hasVisibleCards;
          sec.classList.toggle('is-hidden', !showCat);
          if (!isDefault && showCat) {
            sec.open = true;
          } else if (isDefault) {
            sec.open = sec.hasAttribute('data-default-open');
          }
        });

        if (counterEl) {
          counterEl.textContent = 'Showing ' + visible + ' of ' + totalCount + ' findings';
        }
        if (emptyEl) {
          emptyEl.classList.toggle('is-visible', visible === 0);
        }

        syncUiControls();
      };

      const resetFilters = () => {
        state.severity = 'all';
        state.area = 'all';
        state.tier = 'all';
        state.category = 'all';
        state.query = '';
        applyFilters();
      };

      sevPills.forEach((btn) => {
        btn.addEventListener('click', () => {
          state.severity = btn.getAttribute('data-sev-pill') || 'all';
          applyFilters();
        });
      });

      if (areaSelect) {
        areaSelect.addEventListener('change', () => {
          state.area = areaSelect.value;
          applyFilters();
        });
      }
      if (tierSelect) {
        tierSelect.addEventListener('change', () => {
          state.tier = tierSelect.value;
          applyFilters();
        });
      }
      if (catSelect) {
        catSelect.addEventListener('change', () => {
          state.category = catSelect.value;
          applyFilters();
        });
      }
      if (searchInput) {
        searchInput.addEventListener('input', () => {
          state.query = searchInput.value;
          applyFilters();
        });
      }
      if (resetBtn) resetBtn.addEventListener('click', resetFilters);
      if (emptyResetBtn) emptyResetBtn.addEventListener('click', resetFilters);

      // Expand / Collapse all visible categories
      if (toggleCatsBtn) {
        toggleCatsBtn.addEventListener('click', () => {
          const visibleCats = categorySections.filter((s) => !s.classList.contains('is-hidden'));
          const shouldOpen = !visibleCats.every((s) => s.open);
          visibleCats.forEach((s) => {
            s.open = shouldOpen;
          });
          syncCategoryToggleLabel();
        });
      }

      categorySections.forEach((sec) => {
        sec.addEventListener('toggle', syncCategoryToggleLabel);
      });

      // Prevent external How-to-Prevent link inside <summary> from toggling accordion
      document.querySelectorAll('[data-stop-summary="1"]').forEach((link) => {
        link.addEventListener('click', (e) => {
          e.stopPropagation();
        });
      });

      // Audit trails expand/collapse all
      let auditsExpanded = false;
      if (toggleAuditsBtn) {
        toggleAuditsBtn.addEventListener('click', () => {
          auditsExpanded = !auditsExpanded;
          document.querySelectorAll('.audit-trail-details').forEach((d) => {
            d.open = auditsExpanded;
          });
          toggleAuditsBtn.textContent = auditsExpanded
            ? 'Collapse audit trails'
            : 'Expand audit trails';
        });
      }

      // Interactive Severity Composition Bar & Legend hover readout + click filter -> Tab 2
      const sevReadout = document.getElementById('sev-hover-readout');
      const defaultReadout = sevReadout ? sevReadout.getAttribute('data-default-readout') || '' : '';

      document.querySelectorAll('[data-sev-seg], [data-sev-legend]').forEach((el) => {
        const key = el.getAttribute('data-sev-seg') || el.getAttribute('data-sev-legend') || '';
        const lbl = el.getAttribute('data-sev-label') || '';
        const cnt = el.getAttribute('data-sev-count') || '';
        const pct = el.getAttribute('data-sev-pct') || '';

        const showHover = () => {
          if (sevReadout && lbl) {
            sevReadout.textContent = lbl + ': ' + cnt + ' evaluations (' + pct + '% of total)';
          }
        };
        const resetHover = () => {
          if (sevReadout) {
            sevReadout.textContent = defaultReadout;
          }
        };

        el.addEventListener('mouseenter', showHover);
        el.addEventListener('focus', showHover);
        el.addEventListener('mouseleave', resetHover);
        el.addEventListener('blur', resetHover);

        if (key && key !== 'PASS_NA') {
          const toggleSev = () => {
            state.severity = key;
            applyFilters();
            switchTab('findings', filterBarEl);
          };
          el.addEventListener('click', toggleSev);
          if (el.tagName.toLowerCase() === 'rect') {
            el.addEventListener('keydown', (e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                toggleSev();
              }
            });
          }
        }
      });

      // Area & Tier visual quick jumps -> Tab 2
      document.querySelectorAll('[data-filter-trigger="area"]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const val = btn.getAttribute('data-filter-value') || 'all';
          state.area = val;
          applyFilters();
          switchTab('findings', filterBarEl);
        });
      });

      document.querySelectorAll('[data-filter-trigger="tier"]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const val = btn.getAttribute('data-filter-value') || 'all';
          state.tier = val;
          applyFilters();
          switchTab('findings', filterBarEl);
        });
      });

      // Tab 3 "View findings" button -> Tab 2 filtered to that area
      document.querySelectorAll('[data-area-jump]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const areaId = btn.getAttribute('data-area-jump') || 'all';
          resetFilters();
          state.area = areaId;
          applyFilters();
          switchTab('findings', filterBarEl);
        });
      });

      // Click-to-jump from OWASP Top 10 stacked bar chart -> Tab 2, expand A0x, scroll
      document.querySelectorAll('[data-scroll-cat]').forEach((link) => {
        link.addEventListener('click', (e) => {
          const catId = link.getAttribute('data-scroll-cat');
          if (!catId) return;
          const targetSec = document.getElementById('cat-' + catId);
          if (!targetSec) return;
          e.preventDefault();
          if (targetSec.classList.contains('is-hidden')) {
            resetFilters();
          }
          targetSec.open = true;
          syncCategoryToggleLabel();
          switchTab('findings', targetSec);
          history.replaceState(null, '', '#cat-' + catId);
        });
      });

      // Click-to-copy feedback on file:line chips
      document.querySelectorAll('.file-chip[data-copy-ref]').forEach((chip) => {
        chip.addEventListener('click', () => {
          const ref = chip.getAttribute('data-copy-ref') || '';
          if (!ref) return;
          const markCopied = () => {
            const badge = chip.querySelector('.copy-badge');
            chip.classList.add('is-copied');
            if (badge) badge.textContent = 'Copied';
            setTimeout(() => {
              chip.classList.remove('is-copied');
              if (badge) badge.textContent = '';
            }, 1600);
          };
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(ref).then(markCopied).catch(() => {
              markCopied();
            });
          } else {
            const tmp = document.createElement('textarea');
            tmp.value = ref;
            tmp.setAttribute('readonly', '');
            tmp.style.position = 'absolute';
            tmp.style.left = '-9999px';
            document.body.appendChild(tmp);
            tmp.select();
            try { document.execCommand('copy'); } catch {}
            document.body.removeChild(tmp);
            markCopied();
          }
        });
      });

      // Smooth jump from Backlog Question IDs -> Tab 2, clear conflicting filters, open category, scroll & highlight
      document.querySelectorAll('[data-jump-finding]').forEach((link) => {
        link.addEventListener('click', (e) => {
          const targetId = link.getAttribute('data-jump-finding');
          if (!targetId) return;
          const targetEl = document.getElementById(targetId);
          if (!targetEl) return;
          e.preventDefault();
          if (targetEl.classList.contains('is-hidden')) {
            resetFilters();
          }
          const parentDetails = targetEl.closest('details.cat-accordion');
          if (parentDetails) {
            parentDetails.open = true;
            syncCategoryToggleLabel();
          }
          switchTab('findings', targetEl);
          document.querySelectorAll('.finding-card.is-highlighted').forEach((c) => c.classList.remove('is-highlighted'));
          targetEl.classList.add('is-highlighted');
          setTimeout(() => targetEl.classList.remove('is-highlighted'), 2400);
          history.replaceState(null, '', '#' + targetId);
        });
      });

      // Open all accordions when printing, restore afterward
      let printSnapshots = [];
      window.addEventListener('beforeprint', () => {
        printSnapshots = [];
        document.querySelectorAll('details.cat-accordion, details.audit-trail-details').forEach((d) => {
          printSnapshots.push([d, d.open]);
          d.open = true;
        });
      });
      window.addEventListener('afterprint', () => {
        printSnapshots.forEach(([d, wasOpen]) => {
          d.open = wasOpen;
        });
        printSnapshots = [];
      });

      // Deep-link hash routing on load
      if (window.location.hash) {
        const hashId = window.location.hash.slice(1);
        const hashTarget = document.getElementById(hashId);
        if (hashTarget && document.getElementById('panel-findings')?.contains(hashTarget)) {
          const parentDetails = hashTarget.closest('details.cat-accordion');
          if (parentDetails) parentDetails.open = true;
          if (hashTarget.tagName.toLowerCase() === 'details') hashTarget.open = true;
          switchTab('findings', hashTarget);
        }
      }

      syncCategoryToggleLabel();
    })();
  </script>
</body>
</html>
`;
}

function main() {
  const args = process.argv.slice(2);
  if (args.length < 1 || args[0] === '--help' || args[0] === '-h') {
    console.error('Usage: node render_report_html.mjs <input-report.md> [output-report.html]');
    process.exit(args.length < 1 ? 1 : 0);
  }

  const inputPath = path.resolve(args[0]);
  if (!fs.existsSync(inputPath)) {
    console.error(`Error: Input file not found: ${inputPath}`);
    process.exit(1);
  }

  const outputPath = args[1]
    ? path.resolve(args[1])
    : inputPath.endsWith('.md')
      ? `${inputPath.slice(0, -3)}.html`
      : `${inputPath}.html`;

  const mdContent = fs.readFileSync(inputPath, 'utf8');
  const report = parseReportMarkdown(mdContent);
  const html = generateHtml(report);

  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  fs.writeFileSync(outputPath, html, 'utf8');

  console.log(
    `Rendered ${outputPath} (${report.categories.length} categories, ${report.stats.presentAreas}/${report.stats.totalAreas} areas, ${report.stats.totalTriggered} findings, ${report.stats.auditTotal} audit checks, ${report.backlogRows.length} backlog items)`
  );
}

main();
