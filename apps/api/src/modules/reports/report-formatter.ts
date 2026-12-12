import { redactGitHubSecrets, sanitizeSingleLineSafeText } from '@vibeshield/database';
import { REPORT_SCHEMA_VERSION, type ReportFormat, type ReportType } from '@vibeshield/types';

export function sanitizeExportText(value: unknown, maxLength = 300): string {
  if (value === null || value === undefined) return '';
  const str = typeof value === 'string' ? value : String(value);
  return sanitizeSingleLineSafeText(redactGitHubSecrets(str), maxLength);
}

const FORMULA_TRIGGER_REGEX = /^[\s]*[=+\-@\t\r]/;

/**
 * Escapes a single CSV cell per RFC 4180 and neutralizes spreadsheet formula injection
 * (`=`, `+`, `-`, `@`, tab, CR) by prefixing with a single quote.
 */
export function escapeCsvCell(value: unknown): string {
  if (value === null || value === undefined) {
    return '';
  }
  let text = sanitizeExportText(value, 2000);
  if (FORMULA_TRIGGER_REGEX.test(text)) {
    text = `'${text}`;
  }
  if (/[",\n\r]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

export function buildCsvReport(headers: readonly string[], rows: readonly unknown[][]): Buffer {
  const headerLine = headers.map(escapeCsvCell).join(',');
  const dataLines = rows.map((row) => row.map(escapeCsvCell).join(','));
  const content = [headerLine, ...dataLines].join('\r\n') + '\r\n';
  return Buffer.from(content, 'utf8');
}

export function buildJsonReport(payload: Record<string, unknown>): Buffer {
  const envelope = {
    schemaVersion: REPORT_SCHEMA_VERSION,
    ...payload,
  };
  return Buffer.from(JSON.stringify(envelope, null, 2), 'utf8');
}

export function buildSafeReportFilename(
  reportType: ReportType,
  format: ReportFormat,
  now: Date
): string {
  const slug = reportType.toLowerCase().replace(/[^a-z0-9]+/g, '-');
  const datePart = now.toISOString().slice(0, 10);
  const ext = format.toLowerCase();
  return `vibeshield-${slug}-${datePart}.${ext}`;
}

export function getContentTypeForFormat(format: ReportFormat): string {
  switch (format) {
    case 'PDF':
      return 'application/pdf';
    case 'CSV':
      return 'text/csv; charset=utf-8';
    case 'JSON':
      return 'application/json; charset=utf-8';
  }
}

function escapePdfString(text: string): string {
  // Strip non-printable ASCII and escape PDF literal string delimiters
  const ascii = sanitizeExportText(text, 220).replace(/[^\x20-\x7E]/g, '?');
  return ascii.replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
}

function wrapLine(text: string, maxChars = 88): string[] {
  const clean = sanitizeExportText(text, 1000);
  if (clean.length <= maxChars) return [clean];
  const lines: string[] = [];
  let remaining = clean;
  while (remaining.length > maxChars) {
    let splitIdx = remaining.lastIndexOf(' ', maxChars);
    if (splitIdx <= 0) splitIdx = maxChars;
    lines.push(remaining.slice(0, splitIdx).trim());
    remaining = remaining.slice(splitIdx).trim();
  }
  if (remaining.length > 0) lines.push(remaining);
  return lines;
}

export interface PdfReportSection {
  heading: string;
  lines: string[];
}

export interface PdfReportDocumentInput {
  title: string;
  subtitle: string;
  generatedAt: string;
  scopeSummary: string;
  severityBars?: Array<{ label: string; count: number }>;
  sections: PdfReportSection[];
  limitationsNote: string;
}

/**
 * Generates a valid, self-contained PDF 1.4 document using standard Type1 Helvetica fonts
 * without external binary dependencies or HTML/script rendering.
 */
export function buildPdfReport(input: PdfReportDocumentInput): Buffer {
  const pageWidth = 612;
  const pageHeight = 792;
  const marginX = 48;
  const startY = 744;
  const minY = 56;

  const pages: string[][] = [[]];
  let currentY = startY;

  const pushCmd = (cmd: string) => {
    pages[pages.length - 1]!.push(cmd);
  };

  const ensureSpace = (neededHeight: number) => {
    if (currentY - neededHeight < minY) {
      pages.push([]);
      currentY = startY;
    }
  };

  const drawText = (text: string, x: number, y: number, size = 10, bold = false) => {
    const font = bold ? '/F2' : '/F1';
    pushCmd(`BT ${font} ${size} Tf 1 0 0 1 ${x} ${y} Tm (${escapePdfString(text)}) Tj ET`);
  };

  // Title Header
  drawText('VIBESHIELD SECURITY REPORT', marginX, currentY, 16, true);
  currentY -= 20;
  drawText(input.title, marginX, currentY, 13, true);
  currentY -= 16;
  drawText(input.subtitle, marginX, currentY, 10, false);
  currentY -= 14;
  drawText(`Generated: ${input.generatedAt}`, marginX, currentY, 9, false);
  currentY -= 14;
  for (const line of wrapLine(`Scope: ${input.scopeSummary}`, 86)) {
    drawText(line, marginX, currentY, 9, false);
    currentY -= 12;
  }
  currentY -= 8;

  // Optional Severity Bar Chart
  if (input.severityBars && input.severityBars.length > 0) {
    ensureSpace(24 + input.severityBars.length * 16);
    drawText('Severity Distribution', marginX, currentY, 11, true);
    currentY -= 16;
    const maxCount = Math.max(1, ...input.severityBars.map((b) => b.count));
    for (const bar of input.severityBars) {
      ensureSpace(16);
      drawText(`${bar.label}: ${bar.count}`, marginX, currentY, 9, false);
      const barWidth = Math.round((bar.count / maxCount) * 260);
      if (barWidth > 0) {
        pushCmd(`0.2 0.5 0.8 rg ${marginX + 120} ${currentY - 1} ${barWidth} 8 re f 0 0 0 rg`);
      }
      currentY -= 15;
    }
    currentY -= 8;
  }

  // Sections
  for (const section of input.sections) {
    ensureSpace(28);
    drawText(section.heading, marginX, currentY, 11, true);
    currentY -= 15;
    for (const rawLine of section.lines) {
      for (const wrapped of wrapLine(rawLine, 88)) {
        ensureSpace(14);
        drawText(wrapped, marginX + 8, currentY, 9, false);
        currentY -= 13;
      }
    }
    currentY -= 8;
  }

  // Scope & Limitations Footer
  ensureSpace(40);
  drawText('Scope & Limitations', marginX, currentY, 11, true);
  currentY -= 14;
  for (const line of wrapLine(input.limitationsNote, 88)) {
    ensureSpace(14);
    drawText(line, marginX + 8, currentY, 9, false);
    currentY -= 13;
  }

  // Assemble PDF objects
  // 1: Catalog, 2: Pages, 3: Font F1 (Helvetica), 4: Font F2 (Helvetica-Bold), then pairs of (Page, ContentStream)
  const objects: string[] = [];
  objects.push('1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n');

  const pageObjectIds: number[] = [];
  for (let i = 0; i < pages.length; i += 1) {
    pageObjectIds.push(5 + i * 2);
  }
  objects.push(
    `2 0 obj\n<< /Type /Pages /Kids [${pageObjectIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${pages.length} >>\nendobj\n`
  );
  objects.push('3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n');
  objects.push('4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n');

  for (let i = 0; i < pages.length; i += 1) {
    const pageObjId = 5 + i * 2;
    const contentObjId = pageObjId + 1;
    const streamBody = pages[i]!.join('\n');
    const streamLen = Buffer.byteLength(streamBody, 'utf8');

    objects.push(
      `${pageObjId} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${pageWidth} ${pageHeight}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${contentObjId} 0 R >>\nendobj\n`
    );
    objects.push(
      `${contentObjId} 0 obj\n<< /Length ${streamLen} >>\nstream\n${streamBody}\nendstream\nendobj\n`
    );
  }

  const header = '%PDF-1.4\n';
  const offsets: number[] = [0];
  let currentOffset = Buffer.byteLength(header, 'utf8');
  const bodyParts: string[] = [header];

  for (const obj of objects) {
    offsets.push(currentOffset);
    bodyParts.push(obj);
    currentOffset += Buffer.byteLength(obj, 'utf8');
  }

  const xrefOffset = currentOffset;
  const xrefLines = [`xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`];
  for (let i = 1; i < offsets.length; i += 1) {
    xrefLines.push(`${String(offsets[i]!).padStart(10, '0')} 00000 n \n`);
  }
  const trailer = `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  bodyParts.push(...xrefLines, trailer);

  return Buffer.from(bodyParts.join(''), 'utf8');
}
