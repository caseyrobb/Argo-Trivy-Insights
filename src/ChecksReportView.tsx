import * as React from 'react';

import { ChecksRow, countPassedChecks, flattenChecksReports } from './checksReport';
import { DetailFlyout, FlyoutFacts, FlyoutSection, NotAvailable, useFlyout } from './DetailFlyout';
import { ReportCleanState, ReportDashboard, ReportDashboardColumn } from './ReportDashboard';
import { ReportMetaSection, ScopePills } from './ReportMetaSection';
import { getUrlParam, setUrlParam } from './urlState';

interface ChecksReportViewProps {
  reports: unknown[];
  searchPlaceholder: string;
  emptyMessage: string;
  cleanMessage: string;
  distributionLabel: string;
  exportFileLabel: string;
  showScope?: boolean;
}

function scopeText(row: ChecksRow): string {
  if (row.scopeType && row.scopeValue) {
    return `${row.scopeType}: ${row.scopeValue}`;
  }
  return row.scopeValue ?? row.scopeType ?? '';
}

function buildColumns(showScope: boolean, showStatus: boolean): Array<ReportDashboardColumn<ChecksRow>> {
  const columns: Array<ReportDashboardColumn<ChecksRow>> = [
    { key: 'id', label: 'Check ID', render: (row) => row.id },
  ];

  if (showScope) {
    columns.push({ key: 'namespace', label: 'Namespace', render: (row) => row.namespace ?? '-' });
  }

  columns.push({ key: 'resource', label: 'Resource', render: (row) => row.resource });

  columns.push(
    { key: 'title', label: 'Title', render: (row) => row.title ?? <em className="rd-muted">Not available</em> },
    {
      key: 'category',
      label: 'Category',
      render: (row) => (row.category ? <span className="rd-pill">{row.category}</span> : '-'),
    },
    {
      key: 'severity',
      label: 'Severity',
      render: (row) => <span className={`rd-badge rd-badge--${row.severity.toLowerCase()}`}>{row.severity}</span>,
    }
  );

  if (showStatus) {
    columns.push({
      key: 'status',
      label: 'Status',
      // Failed first when sorted ascending.
      sortValue: (row) => (row.success ? 1 : 0),
      csvValue: (row) => (row.success ? 'PASS' : 'FAIL'),
      render: (row) =>
        row.success ? (
          <span className="rd-status rd-status--pass">
            <i className="fas fa-check-circle" /> Pass
          </span>
        ) : (
          <span className="rd-status rd-status--fail">
            <i className="fas fa-times-circle" /> Fail
          </span>
        ),
    });
  }

  return columns;
}

function rowKey(row: ChecksRow, index: number): string {
  return `${row.id}-${row.resource}-${row.scopeValue ?? ''}-${index}`;
}

function searchPredicate(row: ChecksRow, needle: string): boolean {
  return (
    row.id.toLowerCase().includes(needle) ||
    row.resource.toLowerCase().includes(needle) ||
    row.severity.toLowerCase().includes(needle) ||
    (row.category ?? '').toLowerCase().includes(needle) ||
    (row.title ?? '').toLowerCase().includes(needle) ||
    (row.scopeValue ?? '').toLowerCase().includes(needle) ||
    (row.namespace ?? '').toLowerCase().includes(needle)
  );
}

export const ChecksReportView: React.FC<ChecksReportViewProps> = ({
  reports,
  searchPlaceholder,
  emptyMessage,
  cleanMessage,
  distributionLabel,
  exportFileLabel,
  showScope = false,
}) => {
  const passedParam = `${exportFileLabel}-passed`;
  const [includePassed, setIncludePassed] = React.useState(() => getUrlParam(passedParam) === '1');
  React.useEffect(() => {
    setUrlParam(passedParam, includePassed ? '1' : null);
  }, [includePassed, passedParam]);

  const rows = React.useMemo(() => flattenChecksReports(reports, { includePassed }), [reports, includePassed]);
  const passedCount = React.useMemo(() => countPassedChecks(reports), [reports]);
  const columns = React.useMemo(() => buildColumns(showScope, includePassed), [showScope, includePassed]);
  const flyout = useFlyout<ChecksRow>();

  const passedToggle =
    passedCount > 0 ? (
      <div className="rd-view-toolbar">
        <button type="button" className="rd-export-btn" onClick={() => setIncludePassed((v) => !v)} aria-pressed={includePassed}>
          <i className={includePassed ? 'fas fa-eye-slash' : 'fas fa-eye'} />{' '}
          {includePassed ? 'Hide passed checks' : `Show ${passedCount} passed check${passedCount === 1 ? '' : 's'}`}
        </button>
      </div>
    ) : null;

  if (rows.length === 0) {
    return (
      <>
        {passedToggle}
        <ReportCleanState message={cleanMessage} />
      </>
    );
  }

  const row = flyout.row;
  const scope = row ? scopeText(row) : '';
  return (
    <>
      {passedToggle}
      <ReportDashboard
        rows={rows}
        columns={columns}
        rowKey={rowKey}
        searchPlaceholder={searchPlaceholder}
        searchPredicate={searchPredicate}
        defaultSortKey="severity"
        emptyMessage={emptyMessage}
        distributionLabel={distributionLabel}
        onRowClick={flyout.show}
        exportFileLabel={exportFileLabel}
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
            <>
              <ScopePills
                severity={row.severity}
                category={row.category}
                resource={row.resource}
                namespace={row.namespace}
                showNamespace={showScope}
              />
              {row.success && (
                <span className="rd-status rd-status--pass">
                  <i className="fas fa-check-circle" /> Passed
                </span>
              )}
            </>
          )
        }
      >
        {row && (
          <>
            <FlyoutSection icon="fas fa-align-left" title="Description">
              <p>{row.description ?? <NotAvailable />}</p>
            </FlyoutSection>
            {scope && (
              <FlyoutSection icon="fas fa-crosshairs" title="Applies to">
                <FlyoutFacts
                  facts={[
                    ['Type', row.scopeType],
                    ['Value', row.scopeValue && <span className="rd-mono">{row.scopeValue}</span>],
                  ]}
                />
              </FlyoutSection>
            )}
            <FlyoutSection icon="fas fa-terminal" title="Messages" className="rd-flyout-section--messages">
              {row.messages && row.messages.length > 0 ? (
                <ul>
                  {row.messages.map((message, index) => (
                    <li key={index}>{message}</li>
                  ))}
                </ul>
              ) : (
                <p>
                  <NotAvailable />
                </p>
              )}
            </FlyoutSection>
            <FlyoutSection icon="fas fa-wrench" title="Remediation" className="rd-flyout-section--remediation">
              <p>{row.remediation ?? <NotAvailable />}</p>
            </FlyoutSection>
            <ReportMetaSection meta={row.meta} />
          </>
        )}
      </DetailFlyout>
    </>
  );
};
