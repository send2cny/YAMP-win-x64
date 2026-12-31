<?php
// Mailer.php - send mail for verification and password-reset links.
//
// In the kit (teaching) there is usually no SMTP server, so by default the "email" is written to
// data/secure-app-outbox/ as an .eml file you can open to click the link. If settings.json provides
// smtpHost/smtpPort (and optional from), it sends for real via PHP's mail transport. Production wires
// this to your SMTP relay or a provider API - the rest of the flow is unchanged.
declare(strict_types=1);

final class Mailer
{
    public function __construct(private string $outboxDir, private array $settings = [])
    {
        @mkdir($this->outboxDir, 0700, true);
    }

    /** Returns true on send/queue. On the dev outbox path it also leaves a readable .eml file. */
    public function send(string $to, string $subject, string $body): bool
    {
        $from = $this->settings["smtpFrom"] ?? "no-reply@yamp.local";
        $headers = "From: $from\r\nContent-Type: text/plain; charset=utf-8\r\n";

        if (!empty($this->settings["smtpHost"]) && function_exists("mail")) {
            ini_set("SMTP", (string)$this->settings["smtpHost"]);
            ini_set("smtp_port", (string)($this->settings["smtpPort"] ?? 25));
            return @mail($to, $subject, $body, $headers);
        }

        // dev outbox: write the message so the link can be opened during a lab
        $eml = "To: $to\r\nFrom: $from\r\nSubject: $subject\r\nDate: " . date("r") . "\r\n\r\n" . $body;
        $file = sprintf("%s/%s-%s.eml", $this->outboxDir, date("Ymd-His"), substr(md5($to . $subject), 0, 6));
        return (bool) file_put_contents($file, $eml);
    }
}
