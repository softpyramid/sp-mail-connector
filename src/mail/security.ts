export type MailSecurity = "tls" | "starttls" | "none";

export function parseMailSecurity(value: string): MailSecurity | null {
  const v = value.trim().toLowerCase();
  if (v === "tls" || v === "ssl" || v === "ssl/tls") {
    return "tls";
  }
  if (v === "starttls") {
    return "starttls";
  }
  if (v === "none" || v === "plain") {
    return "none";
  }
  return null;
}

export function requiresInsecureConfirmation(
  imapSecurity: MailSecurity,
  smtpSecurity: MailSecurity,
): boolean {
  return imapSecurity === "none" || smtpSecurity === "none";
}
