import { RawManifest, Severity } from './trivyReport';

export type ComplianceStatus = 'pass' | 'fail' | 'manual';

/** One per-resource check result from `status.detailReport` (reportType: all). */
export interface ComplianceFinding {
  checkID: string;
  title?: string;
  target?: string;
  success: boolean;
  severity?: string;
  category?: string;
  description?: string;
  remediation?: string;
  messages: string[];
}

export interface ComplianceControlRow {
  id: string;
  name: string;
  severity: Severity;
  status: ComplianceStatus;
  totalFail?: number;
  description?: string;
  // Trivy check IDs (e.g. AVD-KCV-0001) and node-collector command IDs
  // this control is evaluated with. Neither = a manual control.
  checkIds: string[];
  commandIds: string[];
  defaultStatus?: string;
  findings: ComplianceFinding[];
}

export interface ComplianceInstance {
  name: string;
  typeId: string;
  title: string;
  version?: string;
  description?: string;
  platform?: string;
  relatedResources: string[];
  reportType?: string;
  cron?: string;
  passCount: number;
  failCount: number;
  updateTimestamp?: string;
  // Whether `status.detailReport` was present - per-resource findings are
  // only produced when spec.reportType is "all".
  hasDetailReport: boolean;
  controls: ComplianceControlRow[];
}

function normalizeSeverity(value: unknown): Severity {
  const upper = typeof value === 'string' ? value.toUpperCase() : '';
  return upper === 'CRITICAL' || upper === 'HIGH' || upper === 'MEDIUM' || upper === 'LOW' ? upper : 'UNKNOWN';
}

function idsOf(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.map((entry: RawManifest) => entry?.id).filter((id): id is string => typeof id === 'string' && !!id);
}

function stringsOf(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string' && !!v) : [];
}

function findingsOf(result: RawManifest): ComplianceFinding[] {
  if (!Array.isArray(result?.checks)) {
    return [];
  }
  const findings: ComplianceFinding[] = [];
  for (const check of result.checks) {
    if (!check?.checkID) {
      continue;
    }
    findings.push({
      checkID: check.checkID,
      title: check.title || undefined,
      target: check.target || undefined,
      success: check.success === true,
      severity: check.severity ? String(check.severity).toUpperCase() : undefined,
      category: check.category || undefined,
      description: check.description || undefined,
      remediation: check.remediation || undefined,
      messages: stringsOf(check.messages),
    });
  }
  return findings;
}

function statusFromDetail(result: RawManifest, findings: ComplianceFinding[]): ComplianceStatus | undefined {
  const raw = typeof result?.status === 'string' ? result.status.toLowerCase() : '';
  if (raw === 'pass' || raw === 'fail' || raw === 'manual') {
    return raw;
  }
  if (findings.length > 0) {
    return findings.some((finding) => !finding.success) ? 'fail' : 'pass';
  }
  return undefined;
}

export function flattenClusterComplianceReports(reports: unknown[]): ComplianceInstance[] {
  const instances: ComplianceInstance[] = [];

  for (const report of reports) {
    const compliance = (report as RawManifest)?.spec?.compliance;
    if (!compliance?.type) {
      continue;
    }

    const specControls = Array.isArray(compliance.controls) ? compliance.controls : [];
    const specById = new Map<string, RawManifest>();
    for (const control of specControls) {
      if (control?.id) {
        specById.set(String(control.id), control);
      }
    }

    const controlChecks = (report as RawManifest)?.status?.summaryReport?.controlCheck;
    const checksById = new Map<string, RawManifest>();
    if (Array.isArray(controlChecks)) {
      for (const check of controlChecks) {
        if (check?.id) {
          checksById.set(String(check.id), check);
        }
      }
    }

    const detailReport = (report as RawManifest)?.status?.detailReport;
    const detailById = new Map<string, RawManifest>();
    if (Array.isArray(detailReport?.results)) {
      for (const result of detailReport.results) {
        if (result?.id) {
          detailById.set(String(result.id), result);
        }
      }
    }

    // Merge spec controls (catalog) with status results - a control can
    // appear in any of them, and some may be missing entirely in older or
    // still-scanning reports, so union the ids instead of iterating one side.
    const allIds = new Set<string>([...specById.keys(), ...checksById.keys(), ...detailById.keys()]);

    const controls: ComplianceControlRow[] = Array.from(allIds).map((id) => {
      const check = checksById.get(id);
      const specControl = specById.get(id);
      const detail = detailById.get(id);
      const findings = findingsOf(detail);
      const name = check?.name ?? specControl?.name ?? detail?.name ?? id;
      const severity = normalizeSeverity(check?.severity ?? specControl?.severity ?? detail?.severity);
      const hasTotalFail = check && typeof check.totalFail === 'number';
      let status: ComplianceStatus;
      if (hasTotalFail) {
        status = check.totalFail > 0 ? 'fail' : 'pass';
      } else {
        status = statusFromDetail(detail, findings) ?? 'manual';
      }

      return {
        id,
        name,
        severity,
        status,
        totalFail: hasTotalFail ? check.totalFail : undefined,
        description: specControl?.description ?? detail?.description,
        checkIds: idsOf(specControl?.checks),
        commandIds: idsOf(specControl?.commands),
        defaultStatus: specControl?.defaultStatus || undefined,
        findings,
      };
    });

    const spec = (report as RawManifest)?.spec ?? {};
    instances.push({
      name: (report as RawManifest)?.metadata?.name ?? compliance.id ?? compliance.type,
      typeId: compliance.type,
      title: compliance.title ?? compliance.type,
      version: compliance.version,
      description: compliance.description || undefined,
      platform: compliance.platform || undefined,
      relatedResources: stringsOf(compliance.relatedResources),
      reportType: spec.reportType || undefined,
      cron: spec.cron || undefined,
      passCount: (report as RawManifest)?.status?.summary?.passCount ?? 0,
      failCount: (report as RawManifest)?.status?.summary?.failCount ?? 0,
      updateTimestamp: (report as RawManifest)?.status?.updateTimestamp,
      hasDetailReport: detailById.size > 0,
      controls,
    });
  }

  return instances;
}
