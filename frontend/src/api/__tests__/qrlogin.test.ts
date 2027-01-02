import { describe, it, expect, vi, beforeEach } from "vitest";

const fetchURL = vi.fn(async () => ({
  json: async () => ({
    code: "abc",
    expiresAt: "2027-01-02T15:00:00Z",
    username: "fabricio",
  }),
}));

vi.mock("../utils", () => ({
  fetchURL: (...args: unknown[]) => fetchURL(...(args as [])),
}));

import {
  buildQRLoginPayload,
  cancelQRLoginCode,
  createQRLoginCode,
} from "../qrlogin";

describe("api do login por QR Code", () => {
  beforeEach(() => fetchURL.mockClear());

  it("gera e cancela nas rotas certas", async () => {
    const created = await createQRLoginCode();
    expect(fetchURL).toHaveBeenCalledWith("/api/qr-login", {
      method: "POST",
    });
    expect(created.username).toBe("fabricio");

    await cancelQRLoginCode();
    expect(fetchURL).toHaveBeenCalledWith("/api/qr-login", {
      method: "DELETE",
    });
  });

  it("payload do QR segue o contrato, sem senha/JWT", () => {
    const payload = buildQRLoginPayload(
      "https://nuvem.exemplo.com",
      "fabricio",
      "codigo-descartavel"
    );
    expect(JSON.parse(payload)).toEqual({
      type: "minhanuvem-login",
      v: 1,
      server: "https://nuvem.exemplo.com",
      username: "fabricio",
      code: "codigo-descartavel",
    });
  });
});
