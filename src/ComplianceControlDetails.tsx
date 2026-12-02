import * as React from 'react';

import { ComplianceControlRow, ComplianceFinding, ComplianceInstance } from './clusterComplianceReport';
import { FlyoutFacts, FlyoutSection, NotAvailable } from './DetailFlyout';
import { formatTimestamp } from './trivyReport';

// detailReport can list every failing resource in the cluster for a single
// control - cap what the flyout renders.
const FINDINGS_LIMIT = 100;

const FindingList: React.FC<{ findings: ComplianceFinding[] }> = ({ findings }) => {
  // Failing results first - they're the actionable ones.
  const sorted = [...findings].sort((a, b) => Number(a.success) - Number(b.success));
  const shown = sorted.slice(0, FINDINGS_LIMIT);
  return (
    <>
      <ul className="ccr-finding-list">
        {shown.map((finding, index) => (
          <li key={`${finding.checkID}-${finding.target ?? ''}-${index}`}>
            <div className="ccr-finding-head">
              <span className={`rd-status rd-status--${finding.success ? 'pass' : 'fail'}`}>
                <i className={finding.success ? 'fas fa-check-circle' : 'fas fa-times-circle'} />
              </span>
              <span className="rd-mono">{finding.target ?? <em className="rd-muted">No target</em>}</span>
            </div>
            <div className="rd-muted">
              {finding.checkID}
              {finding.title ? ` · ${finding.title}` : ''}
            </div>
            {finding.messages.map((message, i) => (
              <div key={i} className="rd-mono ccr-finding-message">
                {message}
              </div>
            ))}
          </li>
        ))}
      </ul>
      {sorted.length > shown.length && <p className="rd-muted">…and {sorted.length - shown.length} more</p>}
    </>
  );
};

export const ControlDetails: React.FC<{ control: ComplianceControlRow; instance?: ComplianceInstance }> = ({
  control,
  instance,
}) => {
  // Remediation is per-check, but every finding of a control usually shares it.
  const remediations = Array.from(new Set(control.findings.map((f) => f.remediation).filter((r): r is string => !!r)));
  return (
    <>
      <FlyoutSection icon="fas fa-align-left" title="Description">
        <p>{control.description ?? <NotAvailable />}</p>
      </FlyoutSection>
      <FlyoutSection icon="fas fa-cogs" title="Evaluation">
        <FlyoutFacts
          facts={[
            ['Checks', control.checkIds.length > 0 && <span className="rd-mono">{control.checkIds.join(', ')}</span>],
            ['Commands', control.commandIds.length > 0 && <span className="rd-mono">{control.commandIds.join(', ')}</span>],
            ['Default status', control.defaultStatus],
            [
              'Mode',
              control.checkIds.length === 0 && control.commandIds.length === 0
                ? 'Manual - no automated check is defined for this control'
                : undefined,
            ],
          ]}
        />
      </FlyoutSection>
      <FlyoutSection icon="fas fa-server" title={`Results (${control.findings.length})`}>
        {control.findings.length > 0 ? (
          <FindingList findings={control.findings} />
        ) : (
          <p>
            <em className="rd-muted">
              {instance && !instance.hasDetailReport
                ? 'Per-resource results are only recorded when the report type is "all".'
                : 'No per-resource results recorded for this control.'}
            </em>
          </p>
        )}
      </FlyoutSection>
      {remediations.length > 0 && (
        <FlyoutSection icon="fas fa-wrench" title="Remediation" className="rd-flyout-section--remediation">
          {remediations.map((remediation) => (
            <p key={remediation}>{remediation}</p>
          ))}
        </FlyoutSection>
      )}
    </>
  );
};

export const FrameworkPanel: React.FC<{ instance: ComplianceInstance }> = ({ instance }) => (
  <div className="rd-panel">
    <h5>{instance.title}</h5>
    {instance.description && <p className="ccr-framework-description">{instance.description}</p>}
    <FlyoutFacts
      facts={[
        ['Framework', [instance.typeId, instance.version].filter(Boolean).join(' ')],
        ['Platform', instance.platform],
        ['Report type', instance.reportType],
        ['Schedule', instance.cron && <span className="rd-mono">{instance.cron}</span>],
        ['Last updated', formatTimestamp(instance.updateTimestamp)],
        ['Report', instance.name],
        [
          'References',
          instance.relatedResources.length > 0 &&
            instance.relatedResources.map((url) => (
              <div key={url}>
                <a className="rd-link" href={url} target="_blank" rel="noopener noreferrer">
                  {url}
                </a>
              </div>
            )),
        ],
      ]}
    />
  </div>
);
