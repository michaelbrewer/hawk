interface OrderRecord {
  id: string;
  total: string;
}

function formatTotal(cents: number): string {
  return `$${(cents / 100).toFixed(2)}`;
}

// Intentional dead helper to exercise KEEN006.
function unusedFormatter(cents: number): string {
  return `${cents} cents`;
}

export async function GET(): Promise<Response> {
  const orders: OrderRecord[] = [
    { id: "ord-1", total: formatTotal(2500) },
  ];
  return Response.json({ orders }, { status: 200 });
}

export async function POST(request: Request): Promise<Response> {
  const body = (await request.json()) as { id: string; cents: number };
  const order: OrderRecord = {
    id: body.id,
    total: formatTotal(body.cents),
  };
  return Response.json({ order }, { status: 201 });
}
