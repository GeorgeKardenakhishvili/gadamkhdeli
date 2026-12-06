"use client";
import dynamic from "next/dynamic";

/** The chat restores itself from sessionStorage, so it renders on the client only (no hydration mismatch). */
export const ChatPanelClient = dynamic(() => import("./ChatPanel").then((m) => m.ChatPanel), { ssr: false });
