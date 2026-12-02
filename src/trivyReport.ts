import type { ReportTab } from './reportKinds';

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
export function scopeFor(report: any): string | undefined {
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
