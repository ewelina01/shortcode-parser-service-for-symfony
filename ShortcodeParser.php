<?php

namespace App\Service;

class ShortcodeParser
{
    private string $encryptionKey;

    public function __construct(string $encryptionKey)
    {
        // use key from .env
        $this->encryptionKey = hash('sha256', $encryptionKey, true);// 32 B for AES-256
    }

    public function parse(string $content, string $textToEncrypt): string
    {
        return preg_replace_callback(
            '/\[link\s+([^\]]+?)\s*\]/',
            function ($matches) use ($textToEncrypt) {
                $attributes = $this->parseAttributes($matches[1]);

                $anchor = $attributes['anchor_text'] ?? '';
                $href = $attributes['href'] ?? 'default';
                $addEncodedParam = isset($attributes['paramToEncode']) && $attributes['paramToEncode'] === 'true';

                $query = [
                    'href' => $href,
                ];

                if ($addEncodedParam) {
                    $query['emp'] = $this->encrypt($textToEncrypt);
                }

                $url = $anchor . '?' . http_build_query($query);

                return sprintf('<a href="%s">%s</a>', htmlspecialchars($url), htmlspecialchars($anchor));
            },
            $content
        );
    }

    private function parseAttributes(string $string): array
    {
        // decode  HTML entity (np. &#39; &quot;)
        $string = html_entity_decode($string, ENT_QUOTES | ENT_HTML5, 'UTF-8');

        $attrs = [];
        preg_match_all('/(\w+)=["\']?([^"\']+)["\']?/', $string, $matches, PREG_SET_ORDER);

        foreach ($matches as $match) {
            $attrs[$match[1]] = $match[2];
        }

        return $attrs;
    }

    private function encrypt(string $data): string
    {
        $iv = random_bytes(16);
        $cipher = 'AES-256-CBC';
        $encrypted = openssl_encrypt($data, $cipher, $this->encryptionKey, OPENSSL_RAW_DATA, $iv);
        return base64_encode($iv . $encrypted);
    }

    public function decrypt(string $encryptedData): ?string
    {
        $cipher = 'AES-256-CBC';
        $decoded = base64_decode($encryptedData);

        // Get IV (first 16 B)
        $iv = substr($decoded, 0, 16);

        // Get encrypted data (the rest of string)
        $encrypted = substr($decoded, 16);

        // Decode
        $decrypted = openssl_decrypt($encrypted, $cipher, $this->encryptionKey, OPENSSL_RAW_DATA, $iv);

        if ($decrypted === false) {
            //echo "Error when decoding: " . openssl_error_string() . "\n";
            return false;
        }

        return $decrypted ?: null;
    }

}
