import {
  House,
  ScanLine,
  Folder,
  Layers,
  ShieldCheck,
  KeyRound,
  Users,
  Code2,
  Shield,
  CreditCard,
  Settings,
  ShieldUser,
} from 'lucide-react';

export const APP_NAV = [
  { href: '/overview', label: 'Dashboard', icon: House },
  { href: '/builds', label: 'Build & Protect', icon: Layers },
  { href: '/projects', label: 'Projects', icon: Folder },
  { href: '/licensing', label: 'Licensing', icon: KeyRound },
  { href: '/profiles', label: 'Protection Profiles', icon: ShieldCheck },
  { href: '/team', label: 'Team', icon: Users },
  { href: '/api-keys', label: 'Developer API', icon: Code2 },
  { href: '/security', label: 'Security', icon: Shield },
  { href: '/billing', label: 'Billing', icon: CreditCard },
  { href: '/settings', label: 'Settings', icon: Settings },
];
export const ADMIN_NAV_ITEM = { href: '/admin', label: 'Platform Admin', icon: ShieldUser };

const SENTINEL_NAV = [
  { href: '/sentinel', label: 'Overview', icon: House },
  { href: '/sentinel/projects', label: 'Projects', icon: Folder },
  { href: '/sentinel/new', label: 'New scan', icon: ScanLine },
  { href: '/sentinel/billing', label: 'Billing', icon: CreditCard },
  { href: '/sentinel/api-keys', label: 'Developer API', icon: Code2 },
  { href: '/sentinel/team', label: 'Team', icon: Users },
  { href: '/sentinel/settings', label: 'Settings', icon: Settings },
];

export function navigationGroups(sentinel: boolean, staff: boolean) {
  const groups = sentinel
    ? [
        { label: 'Workspace', items: SENTINEL_NAV.slice(0, 3) },
        { label: 'Organization', items: SENTINEL_NAV.slice(3) },
      ]
    : [
        { label: 'Workspace', items: [APP_NAV[0], APP_NAV[2], APP_NAV[1], APP_NAV[4], APP_NAV[3]] },
        { label: 'Organization', items: APP_NAV.slice(5) },
      ];
  if (staff) groups.push({ label: 'Platform', items: [ADMIN_NAV_ITEM] });
  return groups;
}
