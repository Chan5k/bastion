import type { Metadata } from 'next';
import './design-tokens.css';
import './globals.css';
import './bastion.css';
import './licensing.css';
import './plans.css';
import { Inter, JetBrains_Mono } from 'next/font/google';

const body = Inter({ subsets: ['latin'], variable: '--font-body-face', display: 'swap' });
const code = JetBrains_Mono({
  subsets: ['latin'],
  variable: '--font-code-face',
  display: 'swap',
});

export const metadata: Metadata = {
  metadataBase: new URL(process.env.PUBLIC_APP_URL ?? 'http://localhost:3000'),
  title: 'Bastion — Secure the Code. Protect the Application.',
  description:
    'Application security from Bastion. Protect commercial Java software with Bastion Protect and assess Java source and JAR artifacts with Bastion Sentinel beta.',
  icons: {
    icon: '/icon.png',
    apple: '/apple-icon.png',
  },
  openGraph: {
    title: 'Bastion — Secure the Code. Protect the Application.',
    description: 'Java application protection and evidence-backed security intelligence.',
    type: 'website',
  },
  twitter: {
    card: 'summary',
    title: 'Bastion — Secure the Code. Protect the Application.',
    description: 'Meet Bastion Protect and Bastion Sentinel beta.',
  },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html
      className={`${body.variable} ${code.variable}`}
      lang="en"
      data-theme="dark"
      suppressHydrationWarning
    >
      <head>
        {/* Apply the persisted theme before first paint so the saved preference
            holds on every route (not just Settings) and there is no flash. */}
        <script
          dangerouslySetInnerHTML={{
            __html:
              "try{var t=localStorage.getItem('bastion.theme');if(t==='light'||t==='dark'){document.documentElement.setAttribute('data-theme',t)}}catch(e){}",
          }}
        />
      </head>
      <body>{children}</body>
    </html>
  );
}
