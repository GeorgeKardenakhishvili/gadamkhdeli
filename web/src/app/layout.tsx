import type { Metadata } from "next";
import { Noto_Sans_Georgian, Geist_Mono } from "next/font/google";
import "./globals.css";
import { LangProvider } from "@/components/LangProvider";
import { Nav } from "@/components/Nav";

const noto = Noto_Sans_Georgian({
  variable: "--font-noto-georgian",
  subsets: ["georgian", "latin"],
});

const mono = Geist_Mono({ variable: "--font-geist-mono", subsets: ["latin"] });

export const metadata: Metadata = {
  title: "გადამხდელი",
  description: "პერსონალური შოპინგ აგენტი ხელმოწერილი მანდატებით",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="ka" className={`${noto.variable} ${mono.variable} h-full antialiased`}>
      <body className="min-h-full flex flex-col">
        <LangProvider>
          <Nav />
          <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6">{children}</main>
        </LangProvider>
      </body>
    </html>
  );
}
