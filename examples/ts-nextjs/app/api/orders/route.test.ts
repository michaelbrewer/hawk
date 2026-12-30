import { describe, expect, it } from "vitest";
import { GET, POST } from "./route";

describe("orders route handlers", () => {
  it("lists orders on GET", async () => {
    const response = await GET();
    const payload = await response.json();

    expect(response.status).toBe(200);
    expect(payload.orders).toEqual([{ id: "ord-1", total: "$25.00" }]);
  });

  it("creates an order on POST", async () => {
    const request = new Request("http://localhost/api/orders", {
      method: "POST",
      body: JSON.stringify({ id: "ord-2", cents: 1999 }),
    });
    const response = await POST(request);
    const payload = await response.json();

    expect(response.status).toBe(201);
    expect(payload.order).toEqual({ id: "ord-2", total: "$19.99" });
  });
});
