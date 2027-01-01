"""Issue one closed set of broker certificates from a pinned public inventory."""
import datetime as dt
import hashlib
import json

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pin(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


def certificate(data):
    cert, = x509.load_pem_x509_certificates(data)
    return cert


def encode(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def issuer(name, now):
    # Each generation has a distinct trust anchor. No signing key is persisted.
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'OpenLit '+name)])
    ca = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
          .public_key(key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now-dt.timedelta(minutes=5)).not_valid_after(now+dt.timedelta(days=365))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
          .sign(key, hashes.SHA256()))
    return ca, key


def issue(old, trusted, authority, now, days):
    old.verify_directly_issued_by(trusted)
    if old.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError('expected a leaf certificate')
    usage = set(old.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
    if not usage or not usage <= {EKU.CLIENT_AUTH, EKU.SERVER_AUTH}:
        raise ValueError('unexpected leaf purpose')
    ca, key = authority
    builder = (x509.CertificateBuilder().subject_name(old.subject).issuer_name(ca.subject)
               .public_key(old.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now-dt.timedelta(minutes=5)).not_valid_after(now+dt.timedelta(days=days)))
    for extension in old.extensions:
        value = extension.value
        if isinstance(value, x509.AuthorityKeyIdentifier):
            value = x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key())
        builder = builder.add_extension(value, extension.critical)
    result = builder.sign(key, hashes.SHA256())
    result.verify_directly_issued_by(ca)
    return result


def replacements(inventory, originals, now, days):
    """Return public PEMs and pin maps only. Never accept an unregistered leaf."""
    if not 14 <= days <= 180:
        raise ValueError('invalid issuance lifetime')
    roots = {}
    signing = {}
    updates = {}
    changes = {}
    for name, item in inventory.items():
        raw = originals[name]
        if item['sha256'] != digest(raw):
            raise ValueError('inventory changed: '+name)
        if item['kind'] == 'trust':
            group = item['group']
            cert = certificate(raw)
            if not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise ValueError('invalid trust anchor')
            if group in roots and pin(roots[group]) != pin(cert):
                raise ValueError('inconsistent trust stores')
            roots[group] = cert
            if group not in signing:
                signing[group] = issuer(group, now)
            updates[name] = encode(signing[group][0])
    for name, item in inventory.items():
        if item['kind'] != 'leaf':
            continue
        group = item['group']
        old = certificate(originals[name])
        new = issue(old, roots[group], signing[group], now, days)
        updates[name] = encode(new)
        if item.get('map'):
            change = changes.setdefault(item['map'], {})
            if pin(old) in change:
                raise ValueError('duplicate credential')
            change[pin(old)] = pin(new)
    seen = set()
    for name, item in inventory.items():
        if item['kind'] != 'pins':
            continue
        field = item['map']
        change = changes[field]
        config = json.loads(originals[name])
        if set(config[field]) != set(change):
            raise ValueError('incomplete identity inventory')
        config[field] = {change[k]: v for k, v in config[field].items()}
        updates[name] = (json.dumps(config, sort_keys=True)+'\n').encode()
        seen.add(field)
    if seen != set(changes) or updates.keys() != originals.keys():
        raise ValueError('incomplete cutover')
    return updates
