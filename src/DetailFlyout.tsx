import * as React from 'react';

/**
 * Side panel showing the full details of a single finding row. Shared by
 * every report view so they get the same focus trap, Escape handling and
 * focus restoration.
 */
export function useFlyout<T>() {
  const [row, setRow] = React.useState<T | null>(null);
  const [open, setOpen] = React.useState(false);
  const show = React.useCallback((next: T) => {
    setRow(next);
    setOpen(true);
  }, []);
  const close = React.useCallback(() => setOpen(false), []);
  return { row, open, show, close };
}

interface DetailFlyoutProps {
  open: boolean;
  onClose: () => void;
  severity?: string;
  eyebrow?: React.ReactNode;
  title: React.ReactNode;
  meta?: React.ReactNode;
  children?: React.ReactNode;
}

export const DetailFlyout: React.FC<DetailFlyoutProps> = ({ open, onClose, severity, eyebrow, title, meta, children }) => {
  const closeButtonRef = React.useRef<HTMLButtonElement | null>(null);
  const flyoutRef = React.useRef<HTMLDivElement | null>(null);
  const triggerRef = React.useRef<HTMLElement | null>(null);

  React.useEffect(() => {
    if (open) {
      triggerRef.current = document.activeElement as HTMLElement | null;
      closeButtonRef.current?.focus();
    } else {
      triggerRef.current?.focus();
    }
  }, [open]);

  React.useEffect(() => {
    if (!open) {
      return;
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
        return;
      }
      if (e.key === 'Tab' && flyoutRef.current) {
        const focusable = flyoutRef.current.querySelectorAll<HTMLElement>(
          'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])'
        );
        if (focusable.length === 0) {
          return;
        }
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  return (
    <>
      <div className={`rd-flyout-overlay${open ? ' rd-flyout-overlay--open' : ''}`} onClick={onClose} />
      <div
        ref={flyoutRef}
        className={`rd-flyout${open ? ' rd-flyout--open' : ''}${severity ? ` rd-flyout--${severity.toLowerCase()}` : ''}`}
        role="dialog"
        aria-modal="true"
        aria-hidden={!open}
        aria-labelledby="rd-flyout-title"
      >
        <button className="rd-flyout-close" ref={closeButtonRef} onClick={onClose} aria-label="Close">
          <i className="fa fa-times" />
        </button>
        <div className="rd-flyout-header">
          {eyebrow && <div className="rd-flyout-eyebrow">{eyebrow}</div>}
          <h4 id="rd-flyout-title">{title}</h4>
          {meta && <div className="rd-flyout-meta">{meta}</div>}
        </div>
        <div className="rd-flyout-body">{children}</div>
      </div>
    </>
  );
};

export const FlyoutSection: React.FC<{ icon: string; title: string; className?: string; children: React.ReactNode }> = ({
  icon,
  title,
  className,
  children,
}) => (
  <div className={`rd-flyout-section${className ? ` ${className}` : ''}`}>
    <h6>
      <i className={icon} />
      {title}
    </h6>
    {children}
  </div>
);

export const NotAvailable: React.FC = () => <em className="rd-muted">Not available</em>;

/** Definition list of label/value pairs; entries with an empty value are skipped. */
export const FlyoutFacts: React.FC<{ facts: Array<[string, React.ReactNode]> }> = ({ facts }) => {
  const present = facts.filter(([, value]) => value !== undefined && value !== null && value !== '' && value !== false);
  if (present.length === 0) {
    return (
      <p>
        <NotAvailable />
      </p>
    );
  }
  return (
    <dl className="rd-facts">
      {present.map(([label, value]) => (
        <React.Fragment key={label}>
          <dt>{label}</dt>
          <dd>{value}</dd>
        </React.Fragment>
      ))}
    </dl>
  );
};
