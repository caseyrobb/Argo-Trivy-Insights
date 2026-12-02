import { applicationFor, RawManifest, ReportMeta, reportMetaFor, resourceLabelFor, scopeFor } from './trivyReport';

export interface SbomHash {
  alg: string;
  content: string;
}

export interface SbomProperty {
  name: string;
  value: string;
}

export interface SbomLicense {
  name: string;
  url?: string;
}

export interface SbomSupplierContact {
  name?: string;
  email?: string;
  phone?: string;
}

/** The SBOM document itself - one per report, shared by all its rows. */
export interface SbomDocumentMeta {
  bomFormat?: string;
  specVersion?: string;
  serialNumber?: string;
  timestamp?: string;
  // The artifact the SBOM describes (usually the container image).
  subject?: string;
  tools: string[];
  componentsCount?: number;
  dependenciesCount?: number;
}

export interface SbomDependencyRef {
  ref: string;
  // Human-readable name@version when the ref resolves to a known component.
  label: string;
}

export interface SbomComponentRow {
  id: string;
  resource: string;
  namespace?: string;
  application?: string;
  name: string;
  group?: string;
  version: string;
  type: string;
  purl?: string;
  licenses: string[];
  licenseDetails: SbomLicense[];
  supplier?: string;
  supplierUrls: string[];
  supplierContacts: SbomSupplierContact[];
  hashes: SbomHash[];
  properties: SbomProperty[];
  dependsOn: SbomDependencyRef[];
  dependedOnBy: SbomDependencyRef[];
  meta: ReportMeta;
  sbom: SbomDocumentMeta;
}

function licenseDetailsFor(component: RawManifest): SbomLicense[] {
  const licenses = component?.licenses;
  if (!Array.isArray(licenses)) {
    return [];
  }
  const result: SbomLicense[] = [];
  for (const entry of licenses) {
    const name = entry?.license?.id ?? entry?.license?.name ?? entry?.expression;
    if (name) {
      result.push({ name, url: entry?.license?.url || undefined });
    }
  }
  return result;
}

function arrayOf<T>(value: unknown, map: (item: RawManifest) => T | undefined): T[] {
  if (!Array.isArray(value)) {
    return [];
  }
  const result: T[] = [];
  for (const item of value) {
    const mapped = map(item);
    if (mapped !== undefined) {
      result.push(mapped);
    }
  }
  return result;
}

function componentLabel(component: RawManifest): string {
  const name = component?.group ? `${component.group}/${component.name}` : component?.name;
  return component?.version ? `${name}@${component.version}` : name;
}

function documentMetaFor(report: RawManifest): SbomDocumentMeta {
  const bom = report?.report?.components ?? {};
  const summary = report?.report?.summary ?? {};
  const subject = bom.metadata?.component;
  return {
    bomFormat: bom.bomFormat || undefined,
    specVersion: bom.specVersion || undefined,
    serialNumber: bom.serialNumber || undefined,
    timestamp: bom.metadata?.timestamp || undefined,
    subject: subject?.name ? componentLabel(subject) : undefined,
    tools: arrayOf(bom.metadata?.tools?.components, (tool) => (tool?.name ? componentLabel(tool) : undefined)),
    componentsCount: typeof summary.componentsCount === 'number' ? summary.componentsCount : undefined,
    dependenciesCount: typeof summary.dependenciesCount === 'number' ? summary.dependenciesCount : undefined,
  };
}

/**
 * Exports rows as a CycloneDX 1.5 JSON BOM. Components from different
 * resources can share a bom-ref, so refs are de-duplicated and the
 * dependency graph is rewritten (per resource) to the exported refs.
 */
export function buildCycloneDxBom(rows: SbomComponentRow[], appName: string): Record<string, unknown> {
  const bomRefCounts = new Map<string, number>();
  const exportedRefByKey = new Map<string, string>();
  const keyFor = (row: { resource: string; namespace?: string }, ref: string) =>
    `${row.namespace ?? ''}\u0000${row.resource}\u0000${ref}`;

  const components = rows.map((row) => {
    const seenCount = bomRefCounts.get(row.id) ?? 0;
    bomRefCounts.set(row.id, seenCount + 1);
    const bomRef = seenCount === 0 ? row.id : `${row.id}-${seenCount}`;
    exportedRefByKey.set(keyFor(row, row.id), bomRef);

    const component: Record<string, unknown> = {
      type: row.type,
      'bom-ref': bomRef,
      name: row.name,
      version: row.version,
      properties: [...row.properties, { name: 'trivy:resource', value: row.resource }],
    };
    if (row.group) {
      component.group = row.group;
    }
    if (row.purl) {
      component.purl = row.purl;
    }
    if (row.licenseDetails.length > 0) {
      component.licenses = row.licenseDetails.map((license) => ({
        license: license.url ? { id: license.name, url: license.url } : { id: license.name },
      }));
    }
    if (row.hashes.length > 0) {
      component.hashes = row.hashes;
    }
    if (row.supplier || row.supplierUrls.length > 0 || row.supplierContacts.length > 0) {
      const supplier: Record<string, unknown> = {};
      if (row.supplier) supplier.name = row.supplier;
      if (row.supplierUrls.length > 0) supplier.url = row.supplierUrls;
      if (row.supplierContacts.length > 0) supplier.contact = row.supplierContacts;
      component.supplier = supplier;
    }
    return component;
  });

  // Only keep edges whose both ends are part of this (possibly filtered) export.
  const dependencies: Array<{ ref: string; dependsOn: string[] }> = [];
  for (const row of rows) {
    const ref = exportedRefByKey.get(keyFor(row, row.id));
    if (!ref || row.dependsOn.length === 0) {
      continue;
    }
    const dependsOn = row.dependsOn
      .map((dep) => exportedRefByKey.get(keyFor(row, dep.ref)))
      .filter((v): v is string => !!v);
    if (dependsOn.length > 0) {
      dependencies.push({ ref, dependsOn });
    }
  }

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      component: {
        type: 'application',
        name: appName || 'application',
      },
    },
    components,
    ...(dependencies.length > 0 ? { dependencies } : {}),
  };
}

export function flattenSbomReports(reports: unknown[]): SbomComponentRow[] {
  const rows: SbomComponentRow[] = [];

  for (const report of reports) {
    const resource = resourceLabelFor(report);
    const namespace = scopeFor(report);
    const application = applicationFor(report);
    const bom = (report as RawManifest)?.report?.components;
    const components = bom?.components;
    if (!Array.isArray(components)) {
      continue;
    }
    const meta = reportMetaFor(report);
    const sbom = documentMetaFor(report);

    // Resolve the dependency graph (bom-ref -> bom-ref) to readable labels.
    // The image itself (metadata.component) is usually the graph root.
    const labelByRef = new Map<string, string>();
    const subject = bom?.metadata?.component;
    if (subject?.['bom-ref']) {
      labelByRef.set(subject['bom-ref'], componentLabel(subject));
    }
    for (const component of components) {
      if (component?.['bom-ref'] && component?.name) {
        labelByRef.set(component['bom-ref'], componentLabel(component));
      }
    }
    const toRef = (ref: string): SbomDependencyRef => ({ ref, label: labelByRef.get(ref) ?? ref });
    const dependsOnByRef = new Map<string, string[]>();
    const dependedOnByRef = new Map<string, string[]>();
    for (const dep of Array.isArray(bom?.dependencies) ? bom.dependencies : []) {
      if (typeof dep?.ref !== 'string' || !Array.isArray(dep.dependsOn)) {
        continue;
      }
      const targets = dep.dependsOn.filter((t: unknown): t is string => typeof t === 'string');
      dependsOnByRef.set(dep.ref, targets);
      for (const target of targets) {
        const parents = dependedOnByRef.get(target);
        if (parents) {
          parents.push(dep.ref);
        } else {
          dependedOnByRef.set(target, [dep.ref]);
        }
      }
    }

    for (const component of components) {
      if (!component?.name) {
        continue;
      }
      const bomRef: string | undefined = component['bom-ref'];
      const licenseDetails = licenseDetailsFor(component);
      rows.push({
        id: bomRef ?? `${component.name}@${component.version ?? 'unknown'}`,
        resource,
        namespace,
        application,
        name: component.name,
        group: component.group || undefined,
        version: component.version ?? 'unknown',
        type: (component.type ?? 'unknown').toLowerCase(),
        purl: component.purl,
        licenses: licenseDetails.map((license) => license.name),
        licenseDetails,
        supplier: component.supplier?.name,
        supplierUrls: arrayOf(component.supplier?.url, (u) => (typeof u === 'string' && u ? u : undefined)),
        supplierContacts: arrayOf(component.supplier?.contact, (c) =>
          c && (c.name || c.email || c.phone)
            ? { name: c.name || undefined, email: c.email || undefined, phone: c.phone || undefined }
            : undefined
        ),
        hashes: arrayOf(component.hashes, (h) => (h?.alg && h?.content ? { alg: h.alg, content: h.content } : undefined)),
        properties: arrayOf(component.properties, (p) =>
          p?.name ? { name: String(p.name), value: p.value == null ? '' : String(p.value) } : undefined
        ),
        dependsOn: bomRef ? (dependsOnByRef.get(bomRef) ?? []).map(toRef) : [],
        dependedOnBy: bomRef ? (dependedOnByRef.get(bomRef) ?? []).map(toRef) : [],
        meta,
        sbom,
      });
    }
  }

  return rows;
}
