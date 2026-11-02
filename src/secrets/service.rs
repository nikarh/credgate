//! A minimal Secret Service client (the D-Bus API KeePassXC and GNOME Keyring implement).
//!
//! Secrets travel over the session bus encrypted (`dh-ietf1024-sha256-aes128-cbc-pkcs7`),
//! since any process of the user can monitor that bus. All entries are read with one
//! `GetSecrets` call, so KeePassXC asks once for all of them.

use std::collections::{BTreeMap, HashMap};

use aes::Aes128;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use futures_util::StreamExt;
use num_bigint::BigUint;
use ring::rand::{SecureRandom, SystemRandom};
use sha2::Sha256;
use zbus::{
    Connection, MatchRule, MessageStream,
    message::Type as MessageType,
    wire::{OwnedObjectPath, OwnedVariant, Variant},
};
use zeroize::Zeroizing;

const DEST: &str = "org.freedesktop.secrets";
const SERVICE_PATH: &str = "/org/freedesktop/secrets";
const SERVICE: &str = "org.freedesktop.Secret.Service";
const ITEM: &str = "org.freedesktop.Secret.Item";
const COLLECTION: &str = "org.freedesktop.Secret.Collection";
const PROMPT: &str = "org.freedesktop.Secret.Prompt";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const ALGORITHM: &str = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

/// The 1024 bit MODP group of RFC 2409 (Oakley group 2), generator 2.
const PRIME_HEX: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD\
                         EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
                         EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF";
const KEY_BYTES: usize = 128;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("secret service: {0}")]
    Dbus(#[from] zbus::Error),
    #[error("no secret service item matches the attributes of \"{0}\"")]
    NotFound(String),
    #[error(
        "{count} secret service items match the attributes of \"{name}\", it has to be exactly one"
    )]
    Ambiguous { name: String, count: usize },
    #[error("unlocking the secret service was dismissed")]
    Dismissed,
    #[error("the secret service did not return \"{0}\" (access denied?)")]
    Missing(String),
    #[error("secret service encryption: {0}")]
    Crypto(&'static str),
}

pub struct Fetched {
    pub value: Zeroizing<String>,
    /// The item's `UserName` attribute (KeePassXC's entry user name).
    pub username: Option<String>,
    /// The collection the item is in, watched for locking.
    pub collection: String,
}

/// Connects to the session bus at its standard path, not wherever the environment says.
pub async fn session_bus() -> Result<Connection, zbus::Error> {
    let uid = nix::unistd::getuid();
    zbus::connection::Builder::address(format!("unix:path=/run/user/{uid}/bus").as_str())
        .build()
        .await
}

/// A session bus connection that KeePassXC can name the program of: it reads the caller's
/// `/proc/<pid>/exe` on the first call of a connection, so that call is made while the
/// link is readable (see [`crate::launch::visible`]).
pub async fn secret_service_bus() -> Result<Connection, zbus::Error> {
    let conn = session_bus().await?;
    crate::launch::visible(property(&conn, SERVICE_PATH, SERVICE, "Collections")).await?;
    Ok(conn)
}

/// Finds an item for each entry (by its attributes) and reads all their secrets at once.
pub async fn fetch(
    conn: &Connection,
    entries: &BTreeMap<String, BTreeMap<String, String>>,
) -> Result<BTreeMap<String, Fetched>, Error> {
    let mut items: BTreeMap<String, OwnedObjectPath> = BTreeMap::new();
    let mut locked = Vec::new();
    for (name, attributes) in entries {
        let reply = conn
            .call_method(
                Some(DEST),
                SERVICE_PATH,
                Some(SERVICE),
                "SearchItems",
                &(attributes,),
            )
            .await?;
        let (unlocked_items, locked_items): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) =
            reply.body().deserialize()?;
        let count = unlocked_items.len() + locked_items.len();
        let item = match (unlocked_items.into_iter().next(), locked_items.first()) {
            _ if count > 1 => {
                return Err(Error::Ambiguous {
                    name: name.clone(),
                    count,
                });
            }
            (Some(item), _) => item,
            (None, Some(item)) => {
                locked.push(item.clone());
                item.clone()
            }
            (None, None) => return Err(Error::NotFound(name.clone())),
        };
        items.insert(name.clone(), item);
    }
    if !locked.is_empty() {
        unlock(conn, &locked).await?;
    }

    let session = Session::open(conn).await?;
    let paths: Vec<&OwnedObjectPath> = items.values().collect();
    let reply = conn
        .call_method(
            Some(DEST),
            SERVICE_PATH,
            Some(SERVICE),
            "GetSecrets",
            &(paths, &session.path),
        )
        .await;
    session.close(conn).await;
    let mut secrets: HashMap<OwnedObjectPath, (OwnedObjectPath, Vec<u8>, Vec<u8>, String)> =
        reply?.body().deserialize()?;

    let mut out = BTreeMap::new();
    for (name, path) in items {
        let (_session, iv, ciphertext, _content_type) = secrets
            .remove(&path)
            .ok_or_else(|| Error::Missing(name.clone()))?;
        let plain = session.decrypt(&iv, &ciphertext)?;
        let value = String::from_utf8(plain.to_vec())
            .map_err(|_| Error::Crypto("the secret is not UTF-8"))?;
        let attributes: BTreeMap<String, String> = property(conn, &path, ITEM, "Attributes")
            .await?
            .try_into()?;
        let collection = path
            .as_str()
            .rsplit_once('/')
            .map(|(c, _)| c.to_owned())
            .unwrap_or_default();
        out.insert(
            name,
            Fetched {
                value: Zeroizing::new(value),
                username: attributes.get("UserName").cloned(),
                collection,
            },
        );
    }
    Ok(out)
}

/// Whether a collection is locked, or gone (when KeePassXC closes a database).
pub async fn is_locked(conn: &Connection, collection: &str) -> bool {
    match property(conn, collection, COLLECTION, "Locked").await {
        Ok(v) => bool::try_from(v).unwrap_or(true),
        Err(_) => true,
    }
}

async fn property(
    conn: &Connection,
    path: &str,
    interface: &str,
    name: &str,
) -> Result<OwnedVariant, zbus::Error> {
    let reply = conn
        .call_method(
            Some(DEST),
            path,
            Some(PROPERTIES),
            "Get",
            &(interface, name),
        )
        .await?;
    reply.body().deserialize()
}

async fn unlock(conn: &Connection, items: &[OwnedObjectPath]) -> Result<(), Error> {
    let reply = conn
        .call_method(Some(DEST), SERVICE_PATH, Some(SERVICE), "Unlock", &(items,))
        .await?;
    let (_unlocked, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) =
        reply.body().deserialize()?;
    run_prompt(conn, &prompt).await
}

/// Shows a Secret Service prompt (`/` means none) and waits for the user's answer.
async fn run_prompt(conn: &Connection, prompt: &OwnedObjectPath) -> Result<(), Error> {
    if prompt.as_str() == "/" {
        return Ok(());
    }
    let rule = MatchRule::builder()
        .msg_type(MessageType::Signal)
        .interface(PROMPT)
        .member("Completed")
        .path(prompt.as_str())
        .build()?;
    let mut completed = MessageStream::for_match_rule(rule, conn, None).await?;
    conn.call_method(Some(DEST), prompt.as_str(), Some(PROMPT), "Prompt", &("",))
        .await?;
    // Waits for the user to answer the unlock dialog, the daemon gives up after a while.
    let msg = completed.next().await.ok_or(Error::Dismissed)??;
    let (dismissed, _result): (bool, OwnedVariant) = msg.body().deserialize()?;
    if dismissed {
        Err(Error::Dismissed)
    } else {
        Ok(())
    }
}

/// An item matching the attributes: its user name, or `None` if there is no such item.
pub struct Existing {
    pub path: OwnedObjectPath,
    pub username: Option<String>,
}

/// The one item matching the attributes, if any (unlocking it if needed).
pub async fn find(
    conn: &Connection,
    name: &str,
    attributes: &BTreeMap<String, String>,
) -> Result<Option<Existing>, Error> {
    let reply = conn
        .call_method(
            Some(DEST),
            SERVICE_PATH,
            Some(SERVICE),
            "SearchItems",
            &(attributes,),
        )
        .await?;
    let (mut items, locked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) =
        reply.body().deserialize()?;
    if !locked.is_empty() {
        unlock(conn, &locked).await?;
    }
    items.extend(locked);
    if items.len() > 1 {
        return Err(Error::Ambiguous {
            name: name.to_owned(),
            count: items.len(),
        });
    }
    let Some(path) = items.pop() else {
        return Ok(None);
    };
    let attributes: BTreeMap<String, String> = property(conn, &path, ITEM, "Attributes")
        .await?
        .try_into()?;
    Ok(Some(Existing {
        username: attributes.get("UserName").cloned(),
        path,
    }))
}

/// Writes a secret: into the existing item, keeping its other attributes (and, in
/// KeePassXC, the entry's history), or into a new item of the default collection.
pub async fn store(
    conn: &Connection,
    existing: Option<&Existing>,
    label: &str,
    attributes: &BTreeMap<String, String>,
    username: Option<&str>,
    value: &[u8],
) -> Result<(), Error> {
    let session = Session::open(conn).await?;
    let result = store_inner(conn, &session, existing, label, attributes, username, value).await;
    session.close(conn).await;
    result
}

async fn store_inner(
    conn: &Connection,
    session: &Session,
    existing: Option<&Existing>,
    label: &str,
    attributes: &BTreeMap<String, String>,
    username: Option<&str>,
    value: &[u8],
) -> Result<(), Error> {
    let secret = session.encrypt(value)?;
    if let Some(item) = existing {
        conn.call_method(
            Some(DEST),
            item.path.as_str(),
            Some(ITEM),
            "SetSecret",
            &(&secret,),
        )
        .await?;
        if let Some(user) = username {
            let mut attrs: BTreeMap<String, String> =
                property(conn, &item.path, ITEM, "Attributes")
                    .await?
                    .try_into()?;
            attrs.insert("UserName".into(), user.to_owned());
            conn.call_method(
                Some(DEST),
                item.path.as_str(),
                Some(PROPERTIES),
                "Set",
                &(ITEM, "Attributes", Variant::from(attrs)),
            )
            .await?;
        }
        return Ok(());
    }

    let collection = default_collection(conn).await?;
    if is_locked(conn, collection.as_str()).await {
        unlock(conn, std::slice::from_ref(&collection)).await?;
    }
    let mut attrs = attributes.clone();
    if let Some(user) = username {
        attrs.insert("UserName".into(), user.to_owned());
    }
    let mut properties: HashMap<&str, Variant<'_>> = HashMap::new();
    properties.insert("org.freedesktop.Secret.Item.Label", Variant::from(label));
    properties.insert(
        "org.freedesktop.Secret.Item.Attributes",
        Variant::from(attrs),
    );
    let reply = conn
        .call_method(
            Some(DEST),
            collection.as_str(),
            Some(COLLECTION),
            "CreateItem",
            &(properties, &secret, false),
        )
        .await?;
    let (_item, prompt): (OwnedObjectPath, OwnedObjectPath) = reply.body().deserialize()?;
    run_prompt(conn, &prompt).await
}

/// The `default` alias, or the only collection there is.
async fn default_collection(conn: &Connection) -> Result<OwnedObjectPath, Error> {
    let reply = conn
        .call_method(
            Some(DEST),
            SERVICE_PATH,
            Some(SERVICE),
            "ReadAlias",
            &("default",),
        )
        .await?;
    let alias: OwnedObjectPath = reply.body().deserialize()?;
    if alias.as_str() != "/" {
        return Ok(alias);
    }
    let collections: Vec<OwnedObjectPath> = property(conn, SERVICE_PATH, SERVICE, "Collections")
        .await?
        .try_into()?;
    match <[OwnedObjectPath; 1]>::try_from(collections) {
        Ok([only]) => Ok(only),
        Err(_) => Err(Error::Crypto(
            "no default secret service collection (open one KeePassXC database, or set its alias)",
        )),
    }
}

/// The Secret Service `Secret` struct: session, IV, ciphertext and content type.
type WireSecret = (OwnedObjectPath, Vec<u8>, Vec<u8>, &'static str);

struct Session {
    path: OwnedObjectPath,
    key: Zeroizing<[u8; 16]>,
}

impl Session {
    async fn open(conn: &Connection) -> Result<Self, Error> {
        let prime =
            BigUint::parse_bytes(PRIME_HEX.as_bytes(), 16).ok_or(Error::Crypto("bad prime"))?;
        let mut private = Zeroizing::new([0u8; KEY_BYTES]);
        SystemRandom::new()
            .fill(private.as_mut())
            .map_err(|_| Error::Crypto("no randomness"))?;
        let private = BigUint::from_bytes_be(private.as_ref());
        let public = BigUint::from(2u8).modpow(&private, &prime);

        let input = Variant::from(public.to_bytes_be());
        let reply = conn
            .call_method(
                Some(DEST),
                SERVICE_PATH,
                Some(SERVICE),
                "OpenSession",
                &(ALGORITHM, input),
            )
            .await?;
        let (output, path): (OwnedVariant, OwnedObjectPath) = reply.body().deserialize()?;
        let server_public: Vec<u8> = output.try_into()?;
        let key = derive_key(&prime, &private, &BigUint::from_bytes_be(&server_public))?;
        Ok(Self { path, key })
    }

    fn decrypt(&self, iv: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        decrypt(&self.key, iv, ciphertext)
    }

    /// A `Secret` struct (`(oayays)`) for this session.
    fn encrypt(&self, value: &[u8]) -> Result<WireSecret, Error> {
        let mut iv = [0u8; 16];
        SystemRandom::new()
            .fill(&mut iv)
            .map_err(|_| Error::Crypto("no randomness"))?;
        let ciphertext = cbc::Encryptor::<Aes128>::new_from_slices(self.key.as_ref(), &iv)
            .map_err(|_| Error::Crypto("bad IV"))?
            .encrypt_padded_vec::<Pkcs7>(value);
        Ok((
            self.path.clone(),
            iv.to_vec(),
            ciphertext,
            "text/plain; charset=utf8",
        ))
    }

    async fn close(&self, conn: &Connection) {
        let _ = conn
            .call_method(
                Some(DEST),
                self.path.as_str(),
                Some("org.freedesktop.Secret.Session"),
                "Close",
                &(),
            )
            .await;
    }
}

/// The AES key, as libsecret derives it: HKDF-SHA256 of the shared secret (big endian,
/// padded to the size of the prime), without salt or info.
fn derive_key(
    prime: &BigUint,
    private: &BigUint,
    server_public: &BigUint,
) -> Result<Zeroizing<[u8; 16]>, Error> {
    let one = BigUint::from(1u8);
    if server_public <= &one || server_public >= &(prime - &one) {
        return Err(Error::Crypto("bad public key from the secret service"));
    }
    let shared = server_public.modpow(private, prime).to_bytes_be();
    let mut padded = Zeroizing::new(vec![0u8; KEY_BYTES.saturating_sub(shared.len())]);
    padded.extend_from_slice(&shared);
    let mut key = Zeroizing::new([0u8; 16]);
    hkdf::Hkdf::<Sha256>::new(None, &padded)
        .expand(&[], key.as_mut())
        .map_err(|_| Error::Crypto("key derivation"))?;
    Ok(key)
}

fn decrypt(key: &[u8; 16], iv: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let decryptor =
        cbc::Decryptor::<Aes128>::new_from_slices(key, iv).map_err(|_| Error::Crypto("bad IV"))?;
    decryptor
        .decrypt_padded_vec::<Pkcs7>(ciphertext)
        .map(Zeroizing::new)
        .map_err(|_| Error::Crypto("bad padding"))
}

#[cfg(test)]
mod tests {
    use pretty_assertions::assert_eq;

    use super::*;

    fn prime() -> BigUint {
        BigUint::parse_bytes(PRIME_HEX.as_bytes(), 16).unwrap()
    }

    #[test]
    fn prime_is_oakley_group_2() {
        assert_eq!(prime().bits(), 1024);
    }

    #[test]
    fn both_sides_derive_the_same_key_and_decrypt() {
        let p = prime();
        let g = BigUint::from(2u8);
        let a = BigUint::from_bytes_be(&[7u8; 128]);
        let b = BigUint::from_bytes_be(&[9u8; 128]);
        let (pa, pb) = (g.modpow(&a, &p), g.modpow(&b, &p));
        let client = derive_key(&p, &a, &pb).unwrap();
        let server = derive_key(&p, &b, &pa).unwrap();
        assert_eq!(*client, *server);

        let iv = [3u8; 16];
        let ciphertext = cbc::Encryptor::<Aes128>::new_from_slices(server.as_ref(), &iv)
            .unwrap()
            .encrypt_padded_vec::<Pkcs7>(b"hunter2");
        assert_eq!(
            decrypt(&client, &iv, &ciphertext).unwrap().as_slice(),
            b"hunter2"
        );
    }

    #[test]
    fn encrypted_secrets_decrypt() {
        let session = Session {
            path: OwnedObjectPath::try_from("/org/freedesktop/secrets/session/1").unwrap(),
            key: Zeroizing::new([5u8; 16]),
        };
        let (path, iv, ciphertext, content_type) = session.encrypt(b"hunter2").unwrap();
        assert_eq!(path.as_str(), "/org/freedesktop/secrets/session/1");
        assert_eq!(content_type, "text/plain; charset=utf8");
        assert_eq!(
            session.decrypt(&iv, &ciphertext).unwrap().as_slice(),
            b"hunter2"
        );
    }

    #[test]
    fn rejects_trivial_public_keys() {
        let p = prime();
        let a = BigUint::from(5u8);
        assert!(derive_key(&p, &a, &BigUint::from(1u8)).is_err());
        assert!(derive_key(&p, &a, &(&p - BigUint::from(1u8))).is_err());
    }
}
