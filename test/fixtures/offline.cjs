// Any outbound request in these tests is a failure.
globalThis.fetch = async () => { throw new Error('offline fixture: unexpected network request'); };
