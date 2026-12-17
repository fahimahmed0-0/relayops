import type { Metadata } from 'next';
import type { ReactNode } from 'react';
import { Geist, Geist_Mono, Instrument_Serif } from 'next/font/google';
import './globals.css';

const geistSans = Geist({
  subsets: ['latin'],
  variable: '--font-sans',
  weight: ['400', '500', '600', '700'],
});

const geistMono = Geist_Mono({
  subsets: ['latin'],
  variable: '--font-mono',
  weight: ['400', '500', '600'],
});

const instrumentSerif = Instrument_Serif({
  subsets: ['latin'],
  variable: '--font-serif',
  weight: ['400'],
  style: ['normal', 'italic'],
});

export const metadata: Metadata = {
  title: 'RelayOps — Zero-Key Live Security, Supply-Chain & Production Auditor',
  description:
    'Deterministic pre-launch auditor with live JS bundle secret detection, npm slopsquatting & OSV.dev CVE checks, TypeScript AST security scanning, and HITL-verified .patch / GitHub PR repairs.',
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html
      lang="en"
      className={`${geistSans.variable} ${geistMono.variable} ${instrumentSerif.variable}`}
    >
      <body className="min-h-screen bg-[#08090f] text-[#f4f5f8] selection:bg-[#4f7cff]/30">
        {children}
      </body>
    </html>
  );
}
