<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Http\Controllers\OrderController;
use PHPUnit\Framework\TestCase;

final class OrderControllerTest extends TestCase
{
    public function testStoreCreatesFormattedOrder(): void
    {
        $controller = new OrderController();
        $order = $controller->store(['id' => 'ord-202', 'amount_cents' => 1950]);

        $this->assertSame('ord-202', $order['id']);
        $this->assertSame('$19.50', $order['total']);
        $this->assertSame('created', $order['status']);
    }

    // Intentional assertion-free test to exercise KEEN004.
    public function testOrderEndpointSmoke(): void
    {
        $controller = new OrderController();
        $controller->index();
    }
}
