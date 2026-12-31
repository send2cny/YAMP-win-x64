<?php
// Validator.php - input validation with regular expressions, on the BACK END.
//
// The same patterns run in the browser (public/validate.js) for instant feedback, but the browser can
// be bypassed with curl/Postman, so the server validates again and treats its own result as the only
// authority. "Validate on the client for UX, re-validate on the server for security."
//
// The patterns live here as the single source of truth and are exported to JSON so the front end reads
// the exact same rules (see rules() / public/validate.js). Every pattern is ANCHORED (^...$) so it must
// match the whole value, and kept simple to avoid catastrophic backtracking (ReDoS).
declare(strict_types=1);

final class Validator
{
    /** The canonical rule set. The front end fetches this so the two never drift apart. */
    public static function rules(): array
    {
        return [
            // 3-32 chars, letters/digits/._- , must start with a letter
            "username" => ['pattern' => '^[A-Za-z][A-Za-z0-9._-]{2,31}$',
                           'message' => '3-32 chars, start with a letter; letters, digits, . _ - only'],
            // pragmatic email - not the full RFC, deliberately strict
            "email"    => ['pattern' => '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$',
                           'message' => 'name@example.com'],
            // Singapore NRIC/FIN: S/T/F/G/M + 7 digits + checksum letter
            "nric"     => ['pattern' => '^[STFGM][0-9]{7}[A-Z]$',
                           'message' => 'e.g. S1234567A'],
            // SG mobile: 8 digits starting 8 or 9 (optional +65)
            "phone"    => ['pattern' => '^(\+65)?[89][0-9]{7}$',
                           'message' => '8-digit SG mobile, optionally +65'],
            // strong password: >=12 chars, upper, lower, digit, symbol
            "password" => ['pattern' => '^(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])(?=.*[^A-Za-z0-9]).{12,128}$',
                           'message' => '>=12 chars with upper, lower, digit and a symbol'],
        ];
    }

    /** True if $value matches the named rule. Server-side, authoritative. */
    public static function ok(string $field, string $value): bool
    {
        $rules = self::rules();
        if (!isset($rules[$field])) {
            return false;                      // unknown field -> reject (allow-list, not deny-list)
        }
        return (bool) preg_match('/' . $rules[$field]['pattern'] . '/', $value);
    }

    /** Validate a whole set of fields; returns [field => message] for the ones that fail. */
    public static function check(array $fields): array
    {
        $errors = [];
        foreach ($fields as $field => $value) {
            if (!self::ok($field, (string) $value)) {
                $errors[$field] = self::rules()[$field]['message'] ?? 'invalid';
            }
        }
        return $errors;
    }
}
