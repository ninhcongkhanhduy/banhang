<?php
class XTemplate {
    private string $content = '';
    private array $vars = [];
    private array $parsedBlocks = [];

    public function __construct(string $filePath) {
        if (!file_exists($filePath)) {
            die("Không tìm thấy file template: " . htmlspecialchars($filePath, ENT_QUOTES, 'UTF-8'));
        }
        $this->content = file_get_contents($filePath);
    }

    private function escapeValue($value): string {
        $str = (string)($value ?? '');
        if (defined('SECURITY_MODE') && SECURITY_MODE === 'vulnerable') {
            return $str;
        }
        return htmlspecialchars($str, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }

    public function assign(string $name, $value): void {
        $this->vars[$name] = $this->escapeValue($value);
    }

    public function assignRaw(string $name, $value): void {
        $this->vars[$name] = (string)($value ?? '');
    }

    private function extractBlock(string $source, string $blockName): ?array {
        $pattern = '/<!--\s*BEGIN:\s*' . preg_quote($blockName, '/') . '\s*-->(.*?)<!--\s*END:\s*' . preg_quote($blockName, '/') . '\s*-->/s';
        if (preg_match($pattern, $source, $matches)) {
            return [
                'full_match' => $matches[0],
                'inner'      => $matches[1]
            ];
        }
        return null;
    }

    private function renderString(string $tpl, array $localVars): string {
        $escapedLocal = [];
        foreach ($localVars as $k => $v) {
            $escapedLocal[$k] = $this->escapeValue($v);
        }
        $merged = array_merge($this->vars, $escapedLocal);
        return preg_replace_callback('/\{([A-Z0-9_]+)\}/', function ($m) use ($merged) {
            return $merged[$m[1]] ?? '';
        }, $tpl);
    }

    public function parse(string $blockName, array $localVars = []): void {
        $block = $this->extractBlock($this->content, $blockName);
        if ($block === null) return;
        if (!isset($this->parsedBlocks[$blockName])) {
            $this->parsedBlocks[$blockName] = '';
        }
        $this->parsedBlocks[$blockName] .= $this->renderString($block['inner'], $localVars);
    }

    private function applyAllBlocks(): string {
        $out = $this->content;
        // Lặp để xử lý cả các block lồng nhau (ví dụ: DON_ROW nằm trong DANH_SACH)
        $maxPass = 5;
        while ($maxPass-- > 0 && preg_match_all('/<!--\s*BEGIN:\s*([A-Z0-9_]+)\s*-->/', $out, $names)) {
            $changed = false;
            foreach ($names[1] as $name) {
                $block = $this->extractBlock($out, $name);
                if ($block === null) continue;
                $replacement = $this->parsedBlocks[$name] ?? '';
                $out = str_replace($block['full_match'], $replacement, $out);
                $changed = true;
            }
            if (!$changed) break;
        }
        return $this->renderString($out, []);
    }

    public function text(): string {
        return $this->applyAllBlocks();
    }

    public function out(): void {
        echo $this->applyAllBlocks();
    }
}