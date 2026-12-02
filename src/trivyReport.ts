import type { ReportTab } from './reportKinds';

// Report manifests arrive as untyped JSON from the Argo CD resource API, and
// Trivy can leave any field missing while a scan is in progress. Parsers read
// them defensively with optional chaining instead of trusting a full CRD type,
// so this is deliberately `any`.
export type RawManifest = any;

export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'] as const;

export type Severity = (typeof SEVERITIES)[number];

export const SEVERITY_ORDER: string[] = [...SEVERITIES];

export function severityRank(severity: string): number {
  const index = SEVERITY_ORDER.indexOf(severity.toUpperCase());
  return index === -1 ? SEVERITY_ORDER.length : index;
}

export const SEVERITY_ICON: Record<Severity, string> = {
  CRITICAL: 'fas fa-times-circle',
  HIGH: 'fas fa-exclamation-triangle',
  MEDIUM: 'fas fa-info-circle',
  LOW: 'far fa-circle',
  UNKNOWN: 'fas fa-question-circle',
};

export const REPORT_KIND_LABEL: Record<ReportTab, string> = {
  Overview: 'Overview',
  VulnerabilityReport: 'Vulnerabilities',
  ExposedSecretReport: 'Exposed Secrets',
  ConfigAuditReport: 'Config Audit',
  RbacAssessmentReport: 'RBAC Assessment',
  InfraAssessmentReport: 'Infra Assessment',
  SbomReport: 'SBOM',
  ClusterComplianceReport: 'Compliance',
};

// Set by the cluster-wide system-level extension on each fetched manifest
// before flattening, so rows can be filtered/labelled by owning Argo CD
// Application. Never set by the per-application view.
export const SOURCE_APP_FIELD = '__argocdApplication';

export function applicationFor(report: any): string | undefined {
  return report?.[SOURCE_APP_FIELD];
}

// Shown in the Namespace column/filter for rows from cluster-scoped report
// CRDs (ClusterVulnerabilityReport etc.). Parentheses can't appear in a real
// namespace name, so this never collides with one.
export const CLUSTER_SCOPE_LABEL = '(cluster)';

/** Namespace for namespaced reports, CLUSTER_SCOPE_LABEL for cluster-scoped ones. */
export function scopeFor(report: RawManifest): string | undefined {
  const namespace = report?.metadata?.namespace;
  if (namespace) {
    return namespace;
  }
  return typeof report?.kind === 'string' && report.kind.startsWith('Cluster') ? CLUSTER_SCOPE_LABEL : undefined;
}

export function resourceLabelFor(report: any): string {
  const labels = report?.metadata?.labels ?? {};
  const containerName = labels['trivy-operator.container.name'];
  const resourceName = labels['trivy-operator.resource.name'];
  const resourceKind = labels['trivy-operator.resource.kind'];

  if (resourceName && containerName) {
    return `${resourceName}/${containerName}`;
  }
  if (containerName) {
    return containerName;
  }
  if (resourceKind && resourceName) {
    return `${resourceKind}/${resourceName}`;
  }
  if (resourceName) {
    return resourceName;
  }
  // Image-keyed reports (e.g. a ClusterSbomReport shared across workloads)
  // carry no workload labels - the image is the most meaningful identity.
  const artifact = report?.report?.artifact;
  if (artifact?.repository) {
    return artifact.tag ? `${artifact.repository}:${artifact.tag}` : artifact.repository;
  }
  return report?.metadata?.name ?? 'unknown';
}

/**
 * Report-level context common to most Trivy report kinds (everything outside
 * the per-finding arrays). One instance is shared by all rows flattened from
 * the same report, so attaching it to each row costs a single reference.
 */
export interface ReportMeta {
  reportName?: string;
  reportKind?: string;
  image?: string;
  digest?: string;
  osFamily?: string;
  osName?: string;
  // True when the OS has reached end of service life - no more security fixes.
  osEosl?: boolean;
  scanner?: string;
  updateTimestamp?: string;
}

export function reportMetaFor(report: RawManifest): ReportMeta {
  const body = report?.report ?? {};
  const artifact = body.artifact ?? {};
  const registry = body.registry?.server;
  let image: string | undefined;
  if (artifact.repository) {
    image = `${registry ? `${registry}/` : ''}${artifact.repository}${artifact.tag ? `:${artifact.tag}` : ''}`;
  }
  const scanner = body.scanner;
  return {
    reportName: report?.metadata?.name,
    reportKind: report?.kind,
    image,
    digest: artifact.digest || undefined,
    osFamily: body.os?.family || undefined,
    osName: body.os?.name || undefined,
    osEosl: typeof body.os?.eosl === 'boolean' ? body.os.eosl : undefined,
    scanner: scanner?.name ? [scanner.name, scanner.version].filter(Boolean).join(' ') : undefined,
    updateTimestamp: body.updateTimestamp ?? report?.metadata?.creationTimestamp,
  };
}

export function formatTimestamp(value?: string): string | undefined {
  if (!value) {
    return undefined;
  }
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}
