import { fetchURL } from "./utils";

// Login por QR Code (MinhaNuvem): o painel pede um código de pareamento de
// uso único e mostra o QR; o app lê e troca o código por um JWT no servidor.
// O QR nunca leva senha, JWT nem senha do cofre — só o código descartável.
export interface QRLoginCode {
  code: string;
  expiresAt: string; // RFC3339
  username: string;
}

export async function createQRLoginCode(): Promise<QRLoginCode> {
  const res = await fetchURL("/api/qr-login", { method: "POST" });
  return (await res.json()) as QRLoginCode;
}

export async function cancelQRLoginCode(): Promise<void> {
  await fetchURL("/api/qr-login", { method: "DELETE" });
}

// Payload exato que o app Android espera ler do QR.
export function buildQRLoginPayload(
  server: string,
  username: string,
  code: string
): string {
  return JSON.stringify({
    type: "minhanuvem-login",
    v: 1,
    server,
    username,
    code,
  });
}
