type BrandMarkProps = {
  className?: string;
  priority?: boolean;
};

export function BrandMark({ className = '' }: BrandMarkProps) {
  return (
    <svg aria-hidden="true" className={`brand-mark ${className}`} viewBox="0 0 32 36" fill="none">
      <path
        d="M16 3C12 6 8 7 3 7l2 13c1 6 5 10 11 13 6-3 10-7 11-13l2-13c-5 0-9-1-13-4Z"
        stroke="currentColor"
        strokeWidth="3"
        strokeLinejoin="round"
      />
      <path
        d="m7 15 7-2 6 4 5-2M9 23l5-4 6 4 4-3"
        stroke="currentColor"
        strokeWidth="3"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function BrandLockup({ className = '', priority = false }: BrandMarkProps) {
  return (
    <span className={`brand-lockup ${className}`}>
      <BrandMark priority={priority} />
      <span>Bastion</span>
    </span>
  );
}
