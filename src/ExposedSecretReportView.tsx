import * as React from 'react';

import { DetailFlyout, FlyoutFacts, FlyoutSection, NotAvailable, useFlyout } from './DetailFlyout';
import { ExposedSecretRow, flattenExposedSecretReports } from './exposedSecretReport';
import { ReportCleanState, ReportDashboard, ReportDashboardColumn } from './ReportDashboard';
import { ReportMetaSection, ScopePills } from './ReportMetaSection';

interface ExposedSecretReportViewProps {
  reports: unknown[];
  showScope?: boolean;
  cleanMessage?: string;
  exportFileLabel?: string;
}

function buildColumns(showScope: boolean): Array<ReportDashboardColumn<ExposedSecretRow>> {
  const columns: Array<ReportDashboardColumn<ExposedSecretRow>> = [
    { key: 'id', label: 'Rule ID', render: (row) => row.id },
  ];

  if (showScope) {
    columns.push({ key: 'namespace', label: 'Namespace', render: (row) => row.namespace ?? '-' });
  }

  columns.push({ key: 'resource', label: 'Resource', render: (row) => row.resource });

  columns.push(
    { key: 'title', label: 'Title', render: (row) => row.title ?? <em className="rd-muted">Not available</em> },
    { key: 'category', label: 'Category', render: (row) => (row.category ? <span className="rd-pill">{row.category}</span> : '-') },
    {
      key: 'severity',
      label: 'Severity',
      render: (row) => <span className={`rd-badge rd-badge--${row.severity.toLowerCase()}`}>{row.severity}</span>,
    },
    { key: 'target', label: 'Target', render: (row) => row.target ?? <em className="rd-muted">Not available</em> }
  );

  return columns;
}

function rowKey(row: ExposedSecretRow, index: number): string {
  return `${row.id}-${row.resource}-${row.target}-${index}`;
}

function searchPredicate(row: ExposedSecretRow, needle: string): boolean {
  return (
    row.id.toLowerCase().includes(needle) ||
    row.resource.toLowerCase().includes(needle) ||
    row.severity.toLowerCase().includes(needle) ||
    (row.category ?? '').toLowerCase().includes(needle) ||
    (row.title ?? '').toLowerCase().includes(needle) ||
    (row.target ?? '').toLowerCase().includes(needle) ||
    (row.namespace ?? '').toLowerCase().includes(needle)
  );
}

export const ExposedSecretReportView: React.FC<ExposedSecretReportViewProps> = ({
  reports,
  showScope = false,
  cleanMessage = 'No exposed secrets found for this application.',
  exportFileLabel = 'exposed-secrets',
}) => {
  const rows = React.useMemo(() => flattenExposedSecretReports(reports), [reports]);
  const columns = React.useMemo(() => buildColumns(showScope), [showScope]);
  const flyout = useFlyout<ExposedSecretRow>();

  if (rows.length === 0) {
    return <ReportCleanState message={cleanMessage} />;
  }

  const row = flyout.row;
  return (
    <>
      <ReportDashboard
        rows={rows}
        columns={columns}
        rowKey={rowKey}
        searchPlaceholder="Filter by rule, resource, category or target..."
        searchPredicate={searchPredicate}
        defaultSortKey="severity"
        emptyMessage="No exposed secrets match your filters."
        distributionLabel="Exposed Secret Distribution"
        exportFileLabel={exportFileLabel}
        onRowClick={flyout.show}
        showNamespaceFilter={showScope}
      />
      <DetailFlyout
        open={flyout.open}
        onClose={flyout.close}
        severity={row?.severity}
        eyebrow={row?.title && row.title !== row.id ? row.id : undefined}
        title={row ? row.title ?? row.id : ''}
        meta={
          row && (
            <ScopePills
              severity={row.severity}
              category={row.category}
              resource={row.resource}
              namespace={row.namespace}
              showNamespace={showScope}
            />
          )
        }
      >
        {row && (
          <>
            <FlyoutSection icon="fas fa-file-code" title="Location">
              <FlyoutFacts facts={[['Target', row.target && <span className="rd-mono">{row.target}</span>]]} />
            </FlyoutSection>
            <FlyoutSection icon="fas fa-terminal" title="Match" className="rd-flyout-section--messages">
              {/* Trivy already redacts the secret value in `match`. */}
              {row.match ? (
                <ul>
                  <li>{row.match}</li>
                </ul>
              ) : (
                <p>
                  <NotAvailable />
                </p>
              )}
            </FlyoutSection>
            <ReportMetaSection meta={row.meta} />
          </>
        )}
      </DetailFlyout>
    </>
  );
};
