/** Sends the verification code through Resend's HTTPS API (no dependency). `fetchImpl` is replaceable for tests. */
export function resendMailer({ apiKey, from, fetchImpl = fetch }) {
  return {
    async sendCode(to, code) {
      const r = await fetchImpl('https://api.resend.com/emails', {
        method: 'POST',
        headers: { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ from, to: [to], subject: 'Your HomeSafe verification code', text: `Your HomeSafe verification code is ${code}.\n\nIt works for 10 minutes. If you did not ask for it, ignore this email.` }),
      });
      if (!r.ok) throw Object.assign(new Error('Could not send the email. Try again in a minute.'), { status: 502 });
    },
  };
}
