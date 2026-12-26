import { AGPL_SOURCE_REPO_URL, getAgplSourceUrl, getAppCommitSha } from '@documenso/lib/constants/app';
import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';

export const SOURCE_CODE_URL = AGPL_SOURCE_REPO_URL;

/**
 * AGPL-3.0 Section 13 source disclosure rendered inside an isolated Shadow DOM host.
 *
 * Uses a non-`<footer>` host element and inline `!important` visibility guards so
 * tenant-supplied custom CSS (e.g. `footer { display: none !important; }`) cannot
 * hide the legal disclosure on signing, direct, embed, or share surfaces.
 * Inline style attributes inside the Shadow DOM are permitted under strict nonced
 * `style-src-elem` because `style-src-attr 'unsafe-inline'` is allowed globally.
 */
export const AppFooter = () => {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const [shadowRoot, setShadowRoot] = useState<ShadowRoot | null>(null);

  const commitSha = getAppCommitSha();
  const sourceUrl = getAgplSourceUrl(commitSha);
  const shortSha = commitSha.length > 12 ? commitSha.slice(0, 7) : commitSha;

  useEffect(() => {
    const host = hostRef.current;

    if (!host) {
      return;
    }

    host.style.setProperty('display', 'block', 'important');
    host.style.setProperty('visibility', 'visible', 'important');
    host.style.setProperty('opacity', '1', 'important');
    host.style.setProperty('position', 'relative', 'important');
    host.style.setProperty('z-index', '20', 'important');
    host.style.setProperty('width', '100%', 'important');

    const root = host.shadowRoot ?? host.attachShadow({ mode: 'open' });
    setShadowRoot(root);
  }, []);

  return (
    <div
      ref={hostRef}
      data-agpl-source-disclosure="true"
      data-agpl-commit-sha={commitSha}
      data-agpl-source-url={sourceUrl}
      style={{
        display: 'block',
        visibility: 'visible',
        opacity: 1,
        width: '100%',
      }}
    >
      {shadowRoot &&
        createPortal(
          <div
            role="contentinfo"
            aria-label="AGPL-3.0 source code disclosure"
            style={{
              all: 'initial',
              display: 'block',
              boxSizing: 'border-box',
              width: '100%',
              maxWidth: '1280px',
              margin: '0 auto',
              padding: '12px 16px 20px',
              textAlign: 'center',
              fontFamily: 'ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif',
              fontSize: '12px',
              lineHeight: '1.5',
              color: '#6b7280',
              background: 'transparent',
            }}
          >
            <span>
              Oppulence Sign is based on Documenso, © Documenso, Inc. and Hill Technologies Inc., licensed under
              AGPL-3.0.{' '}
            </span>
            <a
              href={sourceUrl}
              target="_blank"
              rel="noopener noreferrer"
              data-testid="agpl-source-link"
              style={{
                color: 'inherit',
                textDecoration: 'underline',
                cursor: 'pointer',
              }}
            >
              Source code ({shortSha})
            </a>
          </div>,
          shadowRoot,
        )}
    </div>
  );
};

export const AgplSourceFooter = AppFooter;
