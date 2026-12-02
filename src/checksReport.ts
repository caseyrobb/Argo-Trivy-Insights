import { applicationFor, RawManifest, ReportMeta, reportMetaFor, resourceLabelFor, scopeFor } from './trivyReport';

// Shared by ConfigAuditReport, RbacAssessmentReport, InfraAssessmentReport and
// their Cluster* counterparts - all use the same `.report.checks` schema.
export interface ChecksRow {
  id: string;
  resource: string;
  namespace?: string;
  application?: string;
  severity: string;
  success: boolean;
  category?: string;
  title?: string;
  description?: string;
  messages?: string[];
  remediation?: string;
  // The specific object/field the check applies to, e.g. {type: "Container", value: "nginx"}.
  scopeType?: string;
  scopeValue?: string;
  meta: ReportMeta;
}

export interface FlattenChecksOptions {
  // Passed checks are excluded by default so counts reflect findings only.
  includePassed?: boolean;
}

export function flattenChecksReports(reports: unknown[], options: FlattenChecksOptions = {}): ChecksRow[] {
  const { includePassed = false } = options;
  const rows: ChecksRow[] = [];

  for (const report of reports) {
    const resource = resourceLabelFor(report);
    const namespace = scopeFor(report);
    const application = applicationFor(report);
    const checks = (report as RawManifest)?.report?.checks;
    if (!Array.isArray(checks)) {
      continue;
    }
    const meta = reportMetaFor(report);

    for (const check of checks) {
      if (!check?.checkID) {
        continue;
      }
      const success = check.success === true;
      if (success && !includePassed) {
        continue;
      }
      rows.push({
        id: check.checkID,
        resource,
        namespace,
        application,
        severity: (check.severity ?? 'UNKNOWN').toUpperCase(),
        success,
        category: check.category,
        title: check.title,
        description: check.description,
        messages: Array.isArray(check.messages) ? check.messages : undefined,
        remediation: check.remediation,
        scopeType: check.scope?.type || undefined,
        scopeValue: check.scope?.value || undefined,
        meta,
      });
    }
  }

  return rows;
}

export function countPassedChecks(reports: unknown[]): number {
  let count = 0;
  for (const report of reports) {
    const checks = (report as RawManifest)?.report?.checks;
    if (Array.isArray(checks)) {
      for (const check of checks) {
        if (check?.checkID && check.success === true) {
          count += 1;
        }
      }
    }
  }
  return count;
}
