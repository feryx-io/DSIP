# DSIP: questions and answers

Short answers to questions people ask about DSIP Core 2.0 (a draft). The [specification](../v2.0/dsip_v_2_0_decentralized_session_initiation_protocol.md)
decides wherever this page and it differ; each answer ends with the sections it comes from. For how the parts fit
together, see [the overview](overview.md).

**Identities and addresses**

- [What is a `did:dsip` address?](#what-is-a-diddsip-address)
- [What happened to `did:key`?](#what-happened-to-didkey)
- [Can someone get my public key from my address?](#can-someone-get-my-public-key-from-my-address)
- [Can I change my keys and keep my address?](#can-i-change-my-keys-and-keep-my-address)
- [What is the difference between `did:web` and `did:webvh`?](#what-is-the-difference-between-didweb-and-didwebvh)
- [Which kind of address should I use?](#which-kind-of-address-should-i-use)
- [What happens when the domain of a `did:web` address is down?](#what-happens-when-the-domain-of-a-didweb-address-is-down)
- [Can I have more than one address?](#can-i-have-more-than-one-address)

**Keys and signatures**

- [Which keys are made with a new identity?](#which-keys-are-made-with-a-new-identity)
- [Does my identity key sign my messages?](#does-my-identity-key-sign-my-messages)
- [What signs what?](#what-signs-what)
- [What happens if I lose a phone?](#what-happens-if-i-lose-a-phone)

**Encryption**

- [What is X-Wing for?](#what-is-x-wing-for)
- [How is each thing encrypted?](#how-is-each-thing-encrypted)
- [What can a relay see?](#what-can-a-relay-see)
- [What does "key not found" mean?](#what-does-key-not-found-mean)

**Mailboxes**

- [How do I get a mailbox?](#how-do-i-get-a-mailbox)
- [What happens to my mailbox if I am away for a long time?](#what-happens-to-my-mailbox-if-i-am-away-for-a-long-time)

**Calls**

- [Why does a call to a sleeping phone take longer to ring?](#why-does-a-call-to-a-sleeping-phone-take-longer-to-ring)
- [What does "Reachable" mean?](#what-does-reachable-mean)
- [Why does it still ring for a moment after they answer?](#why-does-it-still-ring-for-a-moment-after-they-answer)
- [What happens when I put a call on hold?](#what-happens-when-i-put-a-call-on-hold)
- [What does the other person hear on hold?](#what-does-the-other-person-hear-on-hold)
- [Can I hold one call and answer another?](#can-i-hold-one-call-and-answer-another)
- [What if we both put the call on hold?](#what-if-we-both-put-the-call-on-hold)
- [What if the other person's app is older?](#what-if-the-other-persons-app-is-older)
- [Does hold work with ordinary phone calls?](#does-hold-work-with-ordinary-phone-calls)

## Identities and addresses

### What is a `did:dsip` address?

A hash of the identity's public keys. The two public keys, a version byte and a field reserved for a later change of keys
make a **key record** of 3,233 bytes. The address is `did:dsip:` and 52 characters: the SHA-256 hash of that record.

People and devices use `did:dsip`. An organization can use an address on its own domain, `did:web` or `did:webvh`, which
publishes the same kinds of keys in a document there.

*Spec: §7.2.*

### What happened to `did:key`?

2.0 does not use it. A `did:key` holds the public key itself, which was fine for a small Ed25519 key. With the
post-quantum keys of 2.0 every address would be about 2,700 characters long, so `did:dsip` holds a hash instead.

*Spec: §7.2.*

### Can someone get my public key from my address?

No, a hash does not work backwards. Your key record travels with your messages, or comes from a lookup. Whoever receives it
hashes it and compares the result with your address, so nobody can put other keys in its place.

*Spec: §7.2.*

### Can I change my keys and keep my address?

- **Encryption key:** yes. Your identity signs a statement that names the new one.
- **Signing key of a `did:dsip`:** no. The address is a hash of it, so a new signing key is a new identity. The key record has
  a field that would let a later version of DSIP change this.
- **`did:web` and `did:webvh`:** yes, both.

*Spec: §7.2, §7.3, §7.5.*

### What is the difference between `did:web` and `did:webvh`?

Both put your public keys in a document on your own domain. The difference is what the web host can do with it:

| | `did:web` | `did:webvh` |
|---|---|---|
| What is published | One document, replaced when it changes | A log of every version, each linked to the one before and signed |
| Can the host put in other keys? | Yes, and nothing in the document shows it | No, a changed log fails its checks |
| Can the host show an old version? | Yes | Yes, but anyone who has seen a newer one refuses it |
| Can the host take it offline? | Yes | Yes |
| The address | `did:web:example.com:alice` | The same, with an identifier made from the first version of the log in front of the domain |

"vh" stands for verifiable history. The log is signed with keys of its own, today usually Ed25519, so against a future
quantum computer the log is only as strong as those signatures. DSIP's own signatures are hybrid with every kind of address.

*Spec: §7.2, §8.4.*

### Which kind of address should I use?

- **A person:** `did:dsip`. It needs no domain and no web host, and nobody can take it away.
- **An organization that wants its name in the address:** `did:webvh` if its apps and servers support it, because the host
  cannot replace the keys. Otherwise `did:web`, which is simpler. Whoever controls the domain or the web host then controls
  the identity.

The three can call and message each other. `did:webvh` needs support in the app and the servers at both ends, and the DSIP
app does not have it yet.

*Spec: §7.2, §8.4.*

### What happens when the domain of a `did:web` address is down?

An app that already holds the document can go on using it for a while. One that does not cannot check the keys. In a
conversation, it keeps what depends on them and asks again, for a day at most, and does not treat the person as a forger.

A `did:dsip` address has no domain to go down.

*Spec: §7.2, §8.1, M§6.2.*

### Can I have more than one address?

Yes, as many as you like: a personal `did:dsip` beside a company's `did:web`, for example. Each is an identity of its own,
with its own keys, devices and contacts, and nothing in DSIP links them. Someone who knows both may still link them, by
your name or by the network they are used from. Whether an app can hold several at once is up to the app.
The DSIP app can, from version 0.13.0.

*Spec: §7.1, §7.2.*

## Keys and signatures

### Which keys are made with a new identity?

Two sets, one for the identity and one for the device it is made on. Each has a signing key and an encryption key:

| | Signing key (`ML-DSA-65-Ed25519`) | Encryption key (X-Wing) |
|---|---|---|
| **Identity**: the address you share | Approves your devices | Lets people seal things to you |
| **Device**: this phone or computer, with a `did:dsip` of its own | Signs messages and calls | Lets people seal things to this device |

The signing key is a hybrid of Ed25519 and ML-DSA-65, used as one key. A signature counts only when both parts are valid, so
forging one means breaking both. X-Wing is a hybrid too, of X25519 and ML-KEM-768.

A device that sends chat messages has one more signing key, for messaging alone ([What signs what?](#what-signs-what)).

*Spec: §7.2, §7.3, §7.4, §10.2, §10.4.*

### Does my identity key sign my messages?

Not in everyday use. The device's key does. The identity's key signs a **delegation**, which says that this device may act for
you, for 30 days at most. Whoever receives a message checks the device's signature, then the delegation, then that the
identity's key record matches the address.

*Spec: §7.3, §7.4.*

### What signs what?

| Signed | With |
|---|---|
| DSIP messages: invites, answers, and the envelope a chat message travels in | The device's hybrid key |
| Delegations and revocations of devices | The identity's hybrid key |
| Chat content inside a conversation's encryption (MLS) | The device's ML-DSA-44 key, made for messaging only and named in its delegation |
| Audio and video packets | Nothing one by one: SRTP checks each packet with the call's keys, which the signed call setup vouches for |

*Spec: §7.4, §10.2, M§6.1, M§6.2, B§7.*

### What happens if I lose a phone?

You revoke that device, and keep your address. You need the identity's key for it, on another device or in a backup.
The identity's encryption key is replaced as well, because the lost phone held it.

*Spec: §7.3, §7.4.*

## Encryption

### What is X-Wing for?

Encryption. It signs nothing. A sender uses your public X-Wing key to lock something that only your private key opens. A sealed
message is therefore signed with the sender's key and encrypted to the receiver's.

It does not encrypt a call's audio itself. It protects the setup and the secrets that faster encryption then works with.

*Spec: §10.4.*

### How is each thing encrypted?

| What | How | X-Wing's part |
|---|---|---|
| Call setup: names, media details, network addresses | Sealed to the receiver's key | Direct |
| Call audio and video | SRTP, with keys the two devices agree directly (DTLS) | Carries a secret from each side that is mixed into those keys |
| Chat messages | MLS group encryption | Used when the conversation agrees on new keys |

The secrets matter because the DTLS exchange alone is not safe from a future quantum computer: a call recorded today could be
opened later. They are mixed in when the call's setup was sealed and both apps support it.

*Spec: §10.4, B§7.1, M§6.1.*

### What can a relay see?

Who contacts whom, and when. When the setup is sealed it cannot read the names, the media details or your network
addresses. It cannot forge a message either, because every message is signed.

*Spec: §10.4, §20.7.*

### What does "key not found" mean?

The app has the address of the person you call and could not get their key record, so it has nothing to seal the call's setup
with. It looks again for a few seconds. If you call all the same, relays on the way can read the setup. The app
asks you first, each time.

*Spec: §10.4.*

## Mailboxes

### How do I get a mailbox?

Your app asks for one. Whoever runs the mailbox server decides who is let in, in one of three ways:

- **Listed:** only the addresses its operator has named, for a company or a family.
- **Open:** anyone, until the number of people the operator allows is reached.
- **By code:** anyone with an admission code from the operator, for example from a sign-up page. A code works once unless the operator says otherwise.

There are no empty mailboxes waiting to be claimed. Your device connects, proves that it belongs to your address, and the server makes a place for
that address. Your address then says where its mailbox is: a `did:web` in its document, a `did:dsip` in a signed notice that your app keeps fresh.
That is what others follow, and only you can change it, so nobody can take your mailbox by signing up somewhere else in your name.

*Messaging Profile M§4.1, M§4.2, M§4.3.*

### What happens to my mailbox if I am away for a long time?

A server may give your place to someone else when none of your devices has connected for its retention time, 30 days as recommended. It then deletes what it
held for you, including messages you had not fetched. An operator who listed your address keeps your place however long you are away.

When you are back, your app asks for a place again by itself. If the server is full, or needs a code, the app says so; a code that was used up does not work
again. Your address, your contacts and the messages on your device are not affected, as they were never only on the server.

**Not solved yet:** the server has also forgotten which conversations it takes messages for, and the app does not tell it again. New conversations work; those
from before can stop receiving. Until that is fixed, connect at least once a month.

*Messaging Profile M§4.1, M§4.4, M§6.6.*

## Calls

### Why does a call to a sleeping phone take longer to ring?

A phone puts apps to sleep. The relay holds the call and has a push sent through Google or Apple. The phone starts the app, which
connects and gets the call. That often takes a second or two, and sometimes much longer. Until the phone answers that
it rings, the caller's app cannot know whether the phone is asleep or out of reach, so it should not play a ringing
tone yet.

*Spec: §12.9, §12.10, W§5.1.*

### What does "Reachable" mean?

The person's phone is asleep or locked, or its app is closed, and a call should still make it ring. Phones stop apps soon after the
screen locks, so without this the person would look offline most of the day.

Before it sleeps, the phone leaves a signed note with its relay, which shows it while the phone is away, for a day at most
unless the phone renews it. The note goes when the phone stops being woken for calls. It means that a call can be tried,
not that it will be answered: a phone that is switched off or has no signal can still show as reachable for a while. A state the
person chose, such as do not disturb, is shown instead of it, and someone who chose to be invisible shows as offline. Only the people allowed to see your presence see any of this.

It takes a relay of dsip-rs release 2026-12-30 or later. The DSIP browser client shows it from version 0.6.0, and the DSIP app from
version 0.15.0; an older app shows such a person as offline.

*Spec: P§13, P§6.*

### Why does it still ring for a moment after they answer?

The two devices agree on the call's encryption only once it is answered, and until then no sound can pass. The DSIP app, from version
0.15.0, goes on ringing until the other side's first sound, for ten seconds at most, so that you do not talk into silence.

What the person who answers says in that moment is not lost. Their app keeps up to the last five seconds on the device, and
sends it a little faster than it was said once the call is connected. Muting discards it.

*Spec: B§7. The rest is up to the app.*

### What happens when I put a call on hold?

Your microphone, camera and screen stop at once, whatever the other side answers. The call itself stays open, so taking it
back is quick, and a hold has no time limit. Either of you can still hang up.

When you resume, both microphones go on as they were. A camera stays off until its owner turns it on again. The relay does not
learn that a call is on hold when the call's setup is sealed.

The DSIP browser client has hold from version 0.5.0, and the DSIP app from version 0.14.0.

*Spec: §12.8 "Hold", §10.4.*

### What does the other person hear on hold?

Whatever your app plays, such as music, or nothing. It comes from your device over the call, encrypted like your voice, and the
other person's app is never asked to fetch it from somewhere else. Their app should show that the call is on hold, and may silence
the music.

The DSIP app plays a tune of its own; in its settings you can choose silence or a music file of yours instead. The DSIP browser client
plays nothing.

*Spec: §12.8 "Hold".*

### Can I hold one call and answer another?

DSIP allows it: each call is a session of its own, and holding one does nothing to the others. Whether you can depends on the
app. The DSIP app can, from version 0.14.0: it holds any number of calls while you talk on one, and lets you answer another call and
switch between them. The DSIP browser client has one call at a time.

*Spec: §12.8 "Hold".*

### What if we both put the call on hold?

Each hold is its own. Nobody hears anything, music included, and the call goes on only once both of you have resumed.

*Spec: §12.8 "Hold".*

### What if the other person's app is older?

You can still hold the call: your microphone and camera stop on your own device, so it does not depend on theirs. An app that does
not know the hold mark cannot say that the call is on hold. The other person just hears your music, or silence.

*Spec: §12.8 "Hold".*

### Does hold work with ordinary phone calls?

Yes, through a gateway that follows the current Gateway Profile. A hold is carried both ways, and so is music that either side plays.

*Spec: G§6.*
