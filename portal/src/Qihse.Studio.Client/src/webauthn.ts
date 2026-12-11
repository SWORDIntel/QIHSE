const decode = (value: string): Uint8Array<ArrayBuffer> => {
  const raw = atob(value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4));
  return Uint8Array.from(raw, (char) => char.charCodeAt(0));
};
const encode = (value: ArrayBuffer): string =>
  btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

export async function getAssertion(options: Record<string, unknown>) {
  const key = options.publicKey as { challenge: string; rpId: string; allowCredentials?: { type: PublicKeyCredentialType; id: string }[]; userVerification?: UserVerificationRequirement; timeout?: number };
  if (!key || typeof key.challenge !== 'string') throw new Error('invalid WebAuthn challenge');
  const credential = await navigator.credentials.get({ publicKey: {
    challenge: decode(key.challenge), rpId: key.rpId,
    allowCredentials: (key.allowCredentials || []).map((c) => ({ type: c.type, id: decode(c.id) })),
    userVerification: key.userVerification || 'required', timeout: key.timeout || 60000,
  } }) as PublicKeyCredential | null;
  if (!credential) throw new Error('WebAuthn assertion cancelled');
  const response = credential.response as AuthenticatorAssertionResponse;
  return { id: credential.id, rawId: encode(credential.rawId), response: {
    clientDataJSON: encode(response.clientDataJSON), authenticatorData: encode(response.authenticatorData),
    signature: encode(response.signature), userHandle: response.userHandle ? encode(response.userHandle) : null,
  } };
}
