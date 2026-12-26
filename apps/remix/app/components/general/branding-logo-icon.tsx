import type { SVGAttributes } from 'react';

export type LogoProps = SVGAttributes<SVGSVGElement>;

/**
 * The Oppulence Sign mark on its own, for spaces too narrow for the wordmark.
 * Drawn in `currentColor`, matching `BrandingLogo`.
 */
export const BrandingLogoIcon = ({ ...props }: LogoProps) => {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 36" role="img" aria-label="Oppulence Sign" {...props}>
      <rect x="4" y="4" width="28" height="28" rx="7" fill="none" stroke="currentColor" strokeWidth="3" />
      <path
        d="M12 18L17 23L25 13"
        fill="none"
        stroke="currentColor"
        strokeWidth="3"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
};
