def diff(found, known):
    return found - known


def sync(store, domain, found, source=None):
    existing = store.known(domain)
    fresh = found - existing

    for host in fresh:
        store.upsert(host, domain, source)

    for host in existing & found:
        store.touch(host)

    return fresh
