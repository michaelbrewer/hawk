<?php

declare(strict_types=1);

namespace App\Http\Controllers;

final class OrderController
{
    /**
     * @return list<array{id: string, total: string}>
     */
    public function index(): array
    {
        return [
            ['id' => 'ord-101', 'total' => $this->formatAmount(4200)],
        ];
    }

    /**
     * @param array{id: string, amount_cents: int} $payload
     * @return array{id: string, total: string, status: string}
     */
    public function store(array $payload): array
    {
        return [
            'id' => $payload['id'],
            'total' => $this->formatAmount($payload['amount_cents']),
            'status' => 'created',
        ];
    }

    private function formatAmount(int $cents): string
    {
        return sprintf('$%.2f', $cents / 100);
    }

    // Intentional dead helper to exercise KEEN006.
    private function legacyDiscount(int $cents): int
    {
        return (int) round($cents * 0.9);
    }
}
