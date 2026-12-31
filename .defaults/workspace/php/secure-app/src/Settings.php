<?php
// Settings.php - small key/value store (used for the MOTD login banner).
declare(strict_types=1);

final class Settings
{
    public static function get(string $name, string $default = ""): string
    {
        try {
            $st = Database::as("user")->prepare("SELECT value FROM app_setting WHERE name = ?");
            $st->execute([$name]);
            $v = $st->fetchColumn();
            return $v === false ? $default : (string) $v;
        } catch (Throwable $e) {
            return $default;
        }
    }

    public static function set(string $name, string $value): void
    {
        Database::as("user")->prepare(
            "INSERT INTO app_setting (name, value) VALUES (?, ?)
             ON DUPLICATE KEY UPDATE value = VALUES(value)")->execute([$name, mb_substr($value, 0, 2000)]);
    }
}
