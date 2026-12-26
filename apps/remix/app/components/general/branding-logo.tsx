import type { SVGAttributes } from 'react';

export type LogoProps = SVGAttributes<SVGSVGElement>;

/**
 * Default brand wordmark SVG for Oppulence Sign. Drawn in `currentColor`, so it
 * follows the active theme text colour without requiring a separate dark variant.
 */
export const BrandingLogo = ({ ...props }: LogoProps) => {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 260 40" role="img" aria-label="Oppulence Sign" {...props}>
      <g fill="currentColor">
        <rect x="2" y="6" width="28" height="28" rx="7" fill="none" stroke="currentColor" strokeWidth="3" />
        <path
          d="M10 20L15 25L23 15"
          fill="none"
          stroke="currentColor"
          strokeWidth="3"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        <text
          x="40"
          y="27"
          fontFamily="ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif"
          fontSize="21"
          fontWeight="700"
          letterSpacing="-0.02em"
        >
          Oppulence Sign
        </text>
      </g>
    </svg>
  );
};
