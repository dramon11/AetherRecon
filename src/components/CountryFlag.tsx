import React from 'react';
import { Globe } from 'lucide-react';
import * as FlagIcons from 'country-flag-icons/react/3x2';

type FlagComponentType = React.ComponentType<React.SVGProps<SVGSVGElement> & { title?: string }>;
const FLAG_MAP = FlagIcons as unknown as Record<string, FlagComponentType | undefined>;

interface CountryFlagProps {
  code?: string | null;
  countryName?: string;
  city?: string;
  size?: 'sm' | 'md' | 'lg';
  showText?: boolean;
  className?: string;
}

const SIZE_CLASSES: Record<'sm' | 'md' | 'lg', string> = {
  sm: 'h-3.5 w-5',
  md: 'h-4 w-6',
  lg: 'h-5 w-7',
};

export const CountryFlag: React.FC<CountryFlagProps> = ({
  code,
  countryName,
  city,
  size = 'sm',
  showText = false,
  className = '',
}) => {
  const normalized = (code || '').trim().toUpperCase();
  const FlagSvg = normalized.length === 2 ? FLAG_MAP[normalized] : undefined;
  const label = countryName || normalized || 'Desconocido';
  const showCity = city && city !== 'N/D' && city !== 'Desconocida' && city !== 'Desconocido';

  return (
    <span className={`inline-flex items-center gap-1.5 min-w-0 ${className}`}>
      {FlagSvg ? (
        <FlagSvg
          title={label}
          aria-label={`Bandera de ${label}`}
          className={`${SIZE_CLASSES[size]} rounded-[2px] object-cover ring-1 ring-black/15 dark:ring-white/15 shrink-0`}
        />
      ) : (
        <Globe
          aria-label="Ubicación internacional"
          className={`${size === 'lg' ? 'h-4 w-4' : 'h-3.5 w-3.5'} text-slate-400 shrink-0`}
        />
      )}
      {showText && (
        <span className="truncate">
          {label}
          {showCity ? `, ${city}` : ''}
        </span>
      )}
    </span>
  );
};
