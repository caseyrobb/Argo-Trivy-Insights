import * as React from 'react';

import { FlyoutFacts, FlyoutSection } from './DetailFlyout';
import { CLUSTER_SCOPE_LABEL, formatTimestamp, ReportMeta } from './trivyReport';

/**
 * Severity / resource / namespace pills for a flyout header. The namespace
 * pill is shown when the view spans namespaces, and always for cluster-scoped
 * findings so they stay recognisable inside a single application's view.
 */
export const ScopePills: React.FC<{
  severity: string;
  resource: string;
  namespace?: string;
  showNamespace?: boolean;
  category?: string;
}> = ({ severity, resource, namespace, showNamespace = false, category }) => (
  <>
    <span className={`rd-badge rd-badge--${severity.toLowerCase()}`}>{severity}</span>
    {category && (
      <span className="rd-pill">
        <i className="fas fa-tag" />
        {category}
      </span>
    )}
    <span className="rd-pill">
      <i className="fas fa-cube" />
      {resource}
    </span>
    {namespace && (showNamespace || namespace === CLUSTER_SCOPE_LABEL) && (
      <span className="rd-pill">
        <i className={namespace === CLUSTER_SCOPE_LABEL ? 'fas fa-globe' : 'fas fa-layer-group'} />
        {namespace === CLUSTER_SCOPE_LABEL ? 'Cluster-scoped' : namespace}
      </span>
    )}
  </>
);

/** Report-level context (scanned image, OS, scanner, scan time) for a flyout. */
export const ReportMetaSection: React.FC<{ meta: ReportMeta }> = ({ meta }) => (
  <>
    {meta.osEosl && (
      <FlyoutSection icon="fas fa-exclamation-triangle" title="End of service life" className="rd-flyout-section--warning">
        <p>
          The base OS{meta.osName || meta.osFamily ? ` (${[meta.osFamily, meta.osName].filter(Boolean).join(' ')})` : ''}{' '}
          is no longer supported upstream and will not receive further security fixes.
        </p>
      </FlyoutSection>
    )}
    <FlyoutSection icon="fas fa-file-alt" title="Scanned artifact">
      <FlyoutFacts
        facts={[
          ['Image', meta.image && <span className="rd-mono">{meta.image}</span>],
          ['Digest', meta.digest && <span className="rd-mono">{meta.digest}</span>],
          ['OS', [meta.osFamily, meta.osName].filter(Boolean).join(' ')],
          ['Scanner', meta.scanner],
          ['Last scanned', formatTimestamp(meta.updateTimestamp)],
          ['Report', meta.reportKind && meta.reportName ? `${meta.reportKind}/${meta.reportName}` : meta.reportName],
        ]}
      />
    </FlyoutSection>
  </>
);
