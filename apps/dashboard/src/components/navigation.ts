import {
  House,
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
