import type { Metadata, Viewport } from "next";
import { headers } from "next/headers";
import { Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";
import { AuthProvider } from "@/components/AuthProvider";
import QueryProvider from "@/components/QueryProvider";
import { TimerProvider } from "@/components/TimerProvider";
import { ThemeProvider } from "@/components/ThemeProvider";
import { MotionProvider } from "@/components/providers/MotionProvider";
import AppShell from "@/components/layout/AppShell";
import { CSP_NONCE_HEADER } from "@/lib/security/csp";

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-inter",
  display: "swap",
  adjustFontFallback: true,
});

const jetbrains = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-jetbrains",
  display: "swap",
});

export const metadata: Metadata = {
  title: "Kagelin",
  description: "Your personal productivity super-app",
  manifest: "/manifest.json",
  appleWebApp: {
    capable: true,
    title: "Kagelin",
  },
  robots: {
    index: false,
    follow: false,
  },
};

export const viewport: Viewport = {
  themeColor: [
    { media: "(prefers-color-scheme: light)", color: "#F8F7F4" },
    { media: "(prefers-color-scheme: dark)", color: "#1A1A1A" },
  ],
  width: "device-width",
  initialScale: 1,
  viewportFit: "cover",
};

const isStaticExport =
  process.env.NEXT_PUBLIC_DEPLOYMENT_MODE === "self-hosted" ||
  process.env.NEXT_PUBLIC_IS_CAPACITOR === "true";

export default async function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  const nonce = isStaticExport
    ? undefined
    : ((await headers()).get(CSP_NONCE_HEADER) ?? undefined);

  return (
    <html
      lang="en"
      className={`${inter.variable} ${jetbrains.variable}`}
      suppressHydrationWarning
    >
      <head>
        <script
          nonce={nonce}
          dangerouslySetInnerHTML={{
            __html: `
              (function() {
                try {
                  var storage = localStorage.getItem('kanso-ui-state');
                  if (storage) {
                    var parsed = JSON.parse(storage);
                    if (parsed && parsed.state) {
                      var state = parsed.state;
                      if (state.viewMode) {
                        document.documentElement.setAttribute('data-view-mode', state.viewMode);
                      }
                    }
                  }
                } catch (e) {}
              })();
            `,
          }}
        />
      </head>
      <body className="font-sans antialiased">
        <ThemeProvider
          attribute="class"
          defaultTheme="system"
          enableSystem
          disableTransitionOnChange
          nonce={nonce}
        >
          <QueryProvider>
            <AuthProvider>
              <TimerProvider>
                <MotionProvider>
                  <AppShell>{children}</AppShell>
                </MotionProvider>
              </TimerProvider>
            </AuthProvider>
          </QueryProvider>
        </ThemeProvider>
      </body>
    </html>
  );
}
