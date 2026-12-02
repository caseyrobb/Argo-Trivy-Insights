import * as React from 'react';

import { FlyoutFacts, FlyoutSection } from './DetailFlyout';
import { ReportMetaSection } from './ReportMetaSection';
import { SbomComponentRow, SbomDependencyRef } from './sbomReport';
import { formatTimestamp } from './trivyReport';

// Dependency lists can run into the hundreds for an image's root package -
// show a bounded slice and say how many were left out.
const DEPENDENCY_LIST_LIMIT = 50;

const DependencyList: React.FC<{ refs: SbomDependencyRef[]; empty: string }> = ({ refs, empty }) => {
  if (refs.length === 0) {
    return (
      <p>
        <em className="rd-muted">{empty}</em>
      </p>
    );
  }
  const shown = refs.slice(0, DEPENDENCY_LIST_LIMIT);
  return (
    <>
      <ul className="sbom-dep-list">
        {shown.map((dep) => (
          <li key={dep.ref} className="rd-mono" title={dep.ref}>
            {dep.label}
          </li>
        ))}
      </ul>
      {refs.length > shown.length && <p className="rd-muted">…and {refs.length - shown.length} more</p>}
    </>
  );
};

export const SbomComponentDetails: React.FC<{ row: SbomComponentRow }> = ({ row }) => (
  <>
    <FlyoutSection icon="fas fa-cube" title="Component">
      <FlyoutFacts
        facts={[
          ['Name', row.name],
          ['Group', row.group],
          ['Version', row.version],
          ['Type', row.type],
          ['PURL', row.purl && <span className="rd-mono">{row.purl}</span>],
          ['BOM ref', <span className="rd-mono">{row.id}</span>],
        ]}
      />
    </FlyoutSection>
    <FlyoutSection icon="fas fa-file-contract" title="Licenses">
      {row.licenseDetails.length > 0 ? (
        <ul>
          {row.licenseDetails.map((license) => (
            <li key={license.name}>
              {license.url ? (
                <a className="rd-link" href={license.url} target="_blank" rel="noopener noreferrer">
                  {license.name}
                </a>
              ) : (
                license.name
              )}
            </li>
          ))}
        </ul>
      ) : (
        <p>
          <em className="rd-muted">Not specified</em>
        </p>
      )}
    </FlyoutSection>
    {(row.supplier || row.supplierUrls.length > 0 || row.supplierContacts.length > 0) && (
      <FlyoutSection icon="fas fa-building" title="Supplier">
        <FlyoutFacts
          facts={[
            ['Name', row.supplier],
            [
              'URL',
              row.supplierUrls.length > 0 &&
                row.supplierUrls.map((url) => (
                  <div key={url}>
                    <a className="rd-link" href={url} target="_blank" rel="noopener noreferrer">
                      {url}
                    </a>
                  </div>
                )),
            ],
            [
              'Contact',
              row.supplierContacts.length > 0 &&
                row.supplierContacts.map((contact, index) => (
                  <div key={index}>{[contact.name, contact.email, contact.phone].filter(Boolean).join(' · ')}</div>
                )),
            ],
          ]}
        />
      </FlyoutSection>
    )}
    {row.hashes.length > 0 && (
      <FlyoutSection icon="fas fa-fingerprint" title="Hashes">
        <FlyoutFacts facts={row.hashes.map((hash) => [hash.alg, <span className="rd-mono">{hash.content}</span>])} />
      </FlyoutSection>
    )}
    <FlyoutSection icon="fas fa-sitemap" title={`Depends on (${row.dependsOn.length})`}>
      <DependencyList refs={row.dependsOn} empty="No direct dependencies recorded." />
    </FlyoutSection>
    <FlyoutSection icon="fas fa-level-up-alt" title={`Required by (${row.dependedOnBy.length})`}>
      <DependencyList refs={row.dependedOnBy} empty="Not required by any other component." />
    </FlyoutSection>
    {row.properties.length > 0 && (
      <FlyoutSection icon="fas fa-list" title="Properties">
        {/* Property names repeat (e.g. several aquasecurity:trivy:FilePath), so don't use FlyoutFacts' label keys. */}
        <dl className="rd-facts">
          {row.properties.map((property, index) => (
            <React.Fragment key={index}>
              <dt>{property.name}</dt>
              <dd className="rd-mono">{property.value}</dd>
            </React.Fragment>
          ))}
        </dl>
      </FlyoutSection>
    )}
    <FlyoutSection icon="fas fa-file-code" title="SBOM document">
      <FlyoutFacts
        facts={[
          ['Describes', row.sbom.subject],
          ['Format', [row.sbom.bomFormat, row.sbom.specVersion].filter(Boolean).join(' ')],
          ['Serial', row.sbom.serialNumber && <span className="rd-mono">{row.sbom.serialNumber}</span>],
          ['Generated', formatTimestamp(row.sbom.timestamp)],
          ['Tools', row.sbom.tools.join(', ')],
          ['Components', row.sbom.componentsCount],
          ['Dependencies', row.sbom.dependenciesCount],
        ]}
      />
    </FlyoutSection>
    <ReportMetaSection meta={row.meta} />
  </>
);
