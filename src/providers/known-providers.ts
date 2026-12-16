import type { MailSecurity, SentCopyMode } from "../db/types.js";

export type ProviderEndpoint = {
  host: string;
  port: number;
  security: MailSecurity;
};

export type KnownProvider = {
  imap: ProviderEndpoint;
  smtp: ProviderEndpoint;
  sentCopyMode: SentCopyMode;
};

const PROVIDERS: Record<string, KnownProvider> = {
  "gmail.com": {
    imap: { host: "imap.gmail.com", port: 993, security: "tls" },
    smtp: { host: "smtp.gmail.com", port: 465, security: "tls" },
    sentCopyMode: "server_saves",
  },
  "googlemail.com": {
    imap: { host: "imap.gmail.com", port: 993, security: "tls" },
    smtp: { host: "smtp.gmail.com", port: 465, security: "tls" },
    sentCopyMode: "server_saves",
  },
  "outlook.com": {
    imap: { host: "outlook.office365.com", port: 993, security: "tls" },
    smtp: { host: "smtp.office365.com", port: 587, security: "starttls" },
    sentCopyMode: "server_saves",
  },
  "hotmail.com": {
    imap: { host: "outlook.office365.com", port: 993, security: "tls" },
    smtp: { host: "smtp.office365.com", port: 587, security: "starttls" },
    sentCopyMode: "server_saves",
  },
  "live.com": {
    imap: { host: "outlook.office365.com", port: 993, security: "tls" },
    smtp: { host: "smtp.office365.com", port: 587, security: "starttls" },
    sentCopyMode: "server_saves",
  },
  "icloud.com": {
    imap: { host: "imap.mail.me.com", port: 993, security: "tls" },
    smtp: { host: "smtp.mail.me.com", port: 587, security: "starttls" },
    sentCopyMode: "server_saves",
  },
  "me.com": {
    imap: { host: "imap.mail.me.com", port: 993, security: "tls" },
    smtp: { host: "smtp.mail.me.com", port: 587, security: "starttls" },
    sentCopyMode: "server_saves",
  },
  "mac.com": {
    imap: { host: "imap.mail.me.com", port: 993, security: "tls" },
    smtp: { host: "smtp.mail.me.com", port: 587, security: "starttls" },
    sentCopyMode: "server_saves",
  },
  "yahoo.com": {
    imap: { host: "imap.mail.yahoo.com", port: 993, security: "tls" },
    smtp: { host: "smtp.mail.yahoo.com", port: 465, security: "tls" },
    sentCopyMode: "append",
  },
  "fastmail.com": {
    imap: { host: "imap.fastmail.com", port: 993, security: "tls" },
    smtp: { host: "smtp.fastmail.com", port: 465, security: "tls" },
    sentCopyMode: "append",
  },
  "zoho.com": {
    imap: { host: "imap.zoho.com", port: 993, security: "tls" },
    smtp: { host: "smtp.zoho.com", port: 465, security: "tls" },
    sentCopyMode: "append",
  },
};

export function lookupKnownProvider(mailboxAddress: string): KnownProvider | null {
  const at = mailboxAddress.lastIndexOf("@");
  if (at <= 0) return null;
  const domain = mailboxAddress.slice(at + 1).trim().toLowerCase();
  return PROVIDERS[domain] ?? null;
}

export function defaultSentCopyMode(mailboxAddress: string): SentCopyMode {
  return lookupKnownProvider(mailboxAddress)?.sentCopyMode ?? "append";
}
