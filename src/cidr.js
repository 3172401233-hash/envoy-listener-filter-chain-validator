function parseV4(ip) {
  const parts = String(ip).split('.');
  if (parts.length !== 4) {
    return null;
  }
  const bytes = parts.map((part) => {
    if (!/^\d+$/.test(part)) {
      return null;
    }
    const value = Number(part);
    return value >= 0 && value <= 255 ? value : null;
  });
  if (bytes.some((value) => value === null)) {
    return null;
  }
  return (
    ((bytes[0] << 24) >>> 0) +
    ((bytes[1] << 16) >>> 0) +
    ((bytes[2] << 8) >>> 0) +
    bytes[3]
  ) >>> 0;
}

export function matchCidrV4(ip, cidr) {
  const [range, prefixText] = String(cidr).split('/');
  const address = parseV4(ip);
  const network = parseV4(range);
  if (address === null || network === null) {
    return false;
  }
  const prefix = prefixText === undefined ? 32 : Number(prefixText);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    return false;
  }
  if (prefix === 0) {
    return true;
  }
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return (address & mask) === (network & mask);
}

export function matchPrefix(ip, cidrList) {
  if (!cidrList || cidrList.length === 0) {
    return true;
  }
  return cidrList.some((cidr) => matchCidrV4(ip, cidr));
}
