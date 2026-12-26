import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'SecureOps Knowledge Assistant',
  description: 'A security operations knowledge assistant powered by TensorPass AI Connect.',
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
