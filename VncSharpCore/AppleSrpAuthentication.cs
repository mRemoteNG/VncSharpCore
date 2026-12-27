// VncSharp - .NET VNC Client Library
// Copyright (C) 2026 VncSharp contributors
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program; if not, write to the Free Software
// Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA

using System;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace VncSharpCore
{
	/// <summary>
	/// The SRP logins of macOS Screen Sharing (RFB security types 33 and 36). Recent macOS versions offer
	/// them next to <see cref="AppleRemoteDesktopAuthentication"/> (type 30) and they keep working where
	/// type 30 is turned off. The password itself is never sent.
	/// </summary>
	/// <remarks>
	/// Apple does not document these security types. This implementation was written for VncSharp from
	/// the protocol behaviour described by other open source clients and was tested against macOS 27.
	/// <para>The cryptography is SRP-6a over the 4096-bit group from RFC 5054 (generator 5) with SHA-512 as
	/// the hash. The server sends a salt and an iteration count; the password is first run through
	/// PBKDF2-HMAC-SHA512 with them, producing 128 bytes that take the place of the password, and the SRP
	/// user name is left empty:</para>
	/// <code>
	/// x  = H(salt | H(":" | PBKDF2(password)))
	/// k  = H(PAD(N) | PAD(g)),  u = H(PAD(A) | PAD(B)),  K = H(PAD(S))
	/// M1 = H((H(N) xor H(PAD(g))) | H("") | salt | PAD(A) | PAD(B) | K)
	/// M2 = H(PAD(A) | M1 | K)
	/// </code>
	/// <para>On the wire every SRP message is prefixed with its 32 bit length. The exchange is:</para>
	/// <list type="number">
	/// <item>Type 36 only: the client sends the type byte, then the account record (the user name with a
	/// 32 bit length and three zero bytes after it) with one more length prefix around it.</item>
	/// <item>Type 33 only: the client sends the type byte and an empty <c>RSA1</c> request, and the server
	/// answers with its 2048-bit RSA public key (DER, after a 4 byte tag and a 16 bit length). The client
	/// encrypts the account record to that key (PKCS#1 v1.5) and sends it in an <c>RSA1</c> envelope
	/// followed by 384 zero bytes, so the user name is not visible on the network either.</item>
	/// <item>The server sends its challenge: N, g, salt, B, the iteration count and a list of options.</item>
	/// <item>The client sends A, M1, the options list unchanged and 16 random bytes. macOS 27 rejects a
	/// proof whose options do not include <c>replay_detection</c>, which is why they are echoed.</item>
	/// <item>The server answers with M2, which the client checks, and then the usual SecurityResult.</item>
	/// </list>
	/// <para>For type 33 each server message carries a short header (frame length, version, type and a
	/// 16 bit message length) and the client's proof goes in an <c>RSA1</c> envelope followed by 384 random
	/// bytes. A refused login shows up where the next message was expected: a bare
	/// SecurityResult for type 36, an empty envelope followed by one for type 33.</para>
	/// <para>The type byte has to go out in the same write as the client's first message; macOS reads them
	/// together and drops the connection otherwise. After the login the session is ordinary, unencrypted
	/// RFB, just as after type 30 (Apple's encrypted session is something the client has to ask for, and
	/// this client does not).</para>
	/// <para>The macOS account needs the Screen Sharing or Remote Management "Observe and Control"
	/// privilege. If its password was reset through an Apple ID or MDM, the SRP data stored for it can be
	/// out of date; setting the password again on the Mac (for example with <c>passwd</c>) refreshes it.</para>
	/// </remarks>
	public static class AppleSrpAuthentication
	{
		/// <summary>
		/// The RFB security type of the SRP login with an RSA encrypted identity.
		/// </summary>
		public const byte RsaSecurityType = 33;

		/// <summary>
		/// The RFB security type of the SRP login with the identity sent in clear.
		/// </summary>
		public const byte DirectSecurityType = 36;

		/// <summary>
		/// Upper bound for any SRP message from the server (a challenge is about 1.2 KB).
		/// </summary>
		public const int MaxServerMessageLength = 16 * 1024;

		private const int GroupLength = 512;
		private const int DerivedKeyLength = 128;
		private const int RsaTrailerLength = 384;
		private const ushort Rsa1Version = 0x0100;
		private const ushort AuthTypeKeyRequest = 0;
		private const ushort AuthTypeSrp = 2;
		private const int ClientRandomLength = 16;
		private const ulong MaxIterations = 10_000_000;
		// 256 byte RSA block minus 11 bytes of PKCS#1 v1.5 padding and 11 bytes of record framing.
		private const int MaxUserNameLength = 256 - 11 - 11;

		// RFC 5054 appendix A, 4096-bit group (the same prime as RFC 3526 group 16).
		private static readonly BigInteger N = FromBigEndian(Convert.FromHexString(
			"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" +
			"020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
			"4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
			"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05" +
			"98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB" +
			"9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
			"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718" +
			"3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33" +
			"A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7" +
			"ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864" +
			"D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2" +
			"08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7" +
			"88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8" +
			"DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2" +
			"233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9" +
			"93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF"));

		private static readonly BigInteger G = 5;

		/// <summary>
		/// The client's proof and what the server must answer to prove it knows the password's verifier.
		/// </summary>
		public sealed class ClientProof
		{
			internal ClientProof(byte[] message, byte[] expectedServerProof)
			{
				Message = message;
				ExpectedServerProof = expectedServerProof;
			}

			/// <summary>
			/// The proof message, framed for the security type and ready to be sent.
			/// </summary>
			public byte[] Message { get; }

			/// <summary>
			/// The M2 value the server's answer must carry.
			/// </summary>
			public byte[] ExpectedServerProof { get; }
		}

		/// <summary>
		/// Builds the first message of a type 36 login: the identity record behind a length word.
		/// It must be sent in the same write as the security type byte.
		/// </summary>
		/// <param name="userName">The macOS user name.</param>
		public static byte[] CreateDirectIdentityMessage(string userName)
		{
			return SrpBuffer(CreateIdentityRecord(userName));
		}

		/// <summary>
		/// Builds the first message of a type 33 login: the request for the Mac's RSA host key.
		/// It must be sent in the same write as the security type byte.
		/// </summary>
		public static byte[] CreateKeyRequest()
		{
			return Rsa1Envelope(AuthTypeKeyRequest, 0, Array.Empty<byte>());
		}

		/// <summary>
		/// Builds the second message of a type 33 login: the identity record RSA encrypted to the Mac's host key.
		/// </summary>
		/// <param name="keyReply">The body of the server's key reply (everything after its length word).</param>
		/// <param name="userName">The macOS user name.</param>
		public static byte[] CreateRsaIdentityMessage(byte[] keyReply, string userName)
		{
			if (keyReply == null) throw new ArgumentNullException(nameof(keyReply));

			// 4 byte tag (00 01 00 00), then the DER SubjectPublicKeyInfo behind a 16 bit length.
			if (keyReply.Length < 6)
				throw new VncProtocolException("The Mac's RSA host key reply is too short.");
			int derLength = keyReply[4] << 8 | keyReply[5];
			if (6 + derLength > keyReply.Length)
				throw new VncProtocolException("The Mac's RSA host key reply is truncated.");

			using (var rsa = RSA.Create()) {
				try {
					rsa.ImportSubjectPublicKeyInfo(new ReadOnlySpan<byte>(keyReply, 6, derLength), out _);
				} catch (CryptographicException e) {
					throw new VncProtocolException("The Mac's RSA host key could not be read.", e);
				}
				if (rsa.KeySize < 2048 || rsa.KeySize > 8192)
					throw new VncProtocolException($"The Mac's RSA host key is {rsa.KeySize} bits; 2048 or more is required.");

				var record = CreateIdentityRecord(userName);
				var cipherText = rsa.Encrypt(record, RSAEncryptionPadding.Pkcs1);
				CryptographicOperations.ZeroMemory(record);

				var body = new byte[cipherText.Length + RsaTrailerLength];
				Buffer.BlockCopy(cipherText, 0, body, 0, cipherText.Length);
				return Rsa1Envelope(AuthTypeSrp, (ushort)cipherText.Length, body);
			}
		}

		/// <summary>
		/// Answers the server's SRP challenge.
		/// </summary>
		/// <param name="challenge">The challenge as an SRP buffer (<c>u32 length, body</c>), without the outer framing.</param>
		/// <param name="password">The macOS user's password.</param>
		/// <param name="securityType"><see cref="RsaSecurityType"/> or <see cref="DirectSecurityType"/>; selects the framing of the proof.</param>
		public static ClientProof CreateProof(byte[] challenge, string password, byte securityType)
		{
			if (password == null) throw new ArgumentNullException(nameof(password));
			if (securityType != RsaSecurityType && securityType != DirectSecurityType)
				throw new ArgumentOutOfRangeException(nameof(securityType));

			var c = new Cursor(UnwrapSrpBuffer(challenge, "SRP challenge"), "SRP challenge");
			c.ReadByte(); // control byte, always 0 so far
			var n = FromBigEndian(c.ReadLv16());
			var g = FromBigEndian(c.ReadLv16());
			var salt = c.ReadLv8();
			var bBytes = c.ReadLv16();
			var iterations = c.ReadUInt64();
			var options = c.ReadLv16();

			// A server choosing its own group could choose a weak one.
			if (n != N || g != G)
				throw new VncProtocolException("The Mac offered an unexpected SRP group; only the RFC 5054 4096-bit group is accepted.");
			if (bBytes.Length > GroupLength)
				throw new VncProtocolException("The Mac's SRP public value is wider than the group.");
			if (salt.Length == 0)
				throw new VncProtocolException("The Mac sent an empty SRP salt.");
			if (iterations == 0 || iterations > MaxIterations)
				throw new VncProtocolException($"The Mac asked for {iterations} PBKDF2 iterations.");
			var B = FromBigEndian(bBytes);
			if (B % N == 0)
				throw new VncProtocolException("The Mac sent an invalid SRP public value.");

			var passwordBytes = Encoding.UTF8.GetBytes(password);
			var derived = Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, (int)iterations, HashAlgorithmName.SHA512, DerivedKeyLength);
			CryptographicOperations.ZeroMemory(passwordBytes);
			var x = FromBigEndian(Hash(salt, Hash(new[] { (byte)':' }, derived)));
			CryptographicOperations.ZeroMemory(derived);

			var aBytes = RandomNumberGenerator.GetBytes(64);
			var a = FromBigEndian(aBytes);
			CryptographicOperations.ZeroMemory(aBytes);
			var A = BigInteger.ModPow(G, a, N);
			var paddedA = Pad(A);
			var paddedB = Pad(B);

			var k = FromBigEndian(Hash(Pad(N), Pad(G)));
			var u = FromBigEndian(Hash(paddedA, paddedB));
			if (u.IsZero)
				throw new VncProtocolException("The SRP scrambling parameter is zero.");

			// S = (B - k * g^x) ^ (a + u * x) mod N
			var kgx = k * BigInteger.ModPow(G, x, N) % N;
			var S = BigInteger.ModPow(((B - kgx) % N + N) % N, a + u * x, N);
			var K = Hash(Pad(S));

			var hn = Hash(ToBigEndian(N));
			var hg = Hash(Pad(G));
			for (var i = 0; i < hn.Length; i++)
				hn[i] ^= hg[i];
			var m1 = Hash(hn, Hash(Array.Empty<byte>()), salt, paddedA, paddedB, K);
			var m2 = Hash(paddedA, m1, K);

			var inner = Concat(Lv16(paddedA), Lv8(m1), Lv16(options), Lv8(RandomNumberGenerator.GetBytes(ClientRandomLength)));
			byte[] message;
			if (securityType == DirectSecurityType) {
				message = SrpBuffer(SrpBuffer(inner));
			} else {
				var buffer = SrpBuffer(inner);
				var body = new byte[buffer.Length + RsaTrailerLength];
				Buffer.BlockCopy(buffer, 0, body, 0, buffer.Length);
				RandomNumberGenerator.Fill(new Span<byte>(body, buffer.Length, RsaTrailerLength));
				message = Rsa1Envelope(AuthTypeSrp, (ushort)buffer.Length, body);
			}
			return new ClientProof(message, m2);
		}

		/// <summary>
		/// Checks the server's answer to the client proof.
		/// </summary>
		/// <param name="serverProof">The server's answer as an SRP buffer, without the outer framing.</param>
		/// <param name="proof">The proof the client sent.</param>
		/// <returns>True if the server proved it knows the password's verifier.</returns>
		public static bool VerifyServerProof(byte[] serverProof, ClientProof proof)
		{
			if (proof == null) throw new ArgumentNullException(nameof(proof));
			var c = new Cursor(UnwrapSrpBuffer(serverProof, "SRP server proof"), "SRP server proof");
			var m2 = c.ReadLv8();
			return CryptographicOperations.FixedTimeEquals(m2, proof.ExpectedServerProof);
		}

		/// <summary>
		/// The identity record: an SRP buffer holding <c>u32 user length, user name, 00 00 00</c>.
		/// </summary>
		private static byte[] CreateIdentityRecord(string userName)
		{
			if (string.IsNullOrEmpty(userName)) throw new ArgumentException("A user name is required.", nameof(userName));
			var user = Encoding.UTF8.GetBytes(userName);
			if (user.Length > MaxUserNameLength)
				throw new ArgumentException($"The user name is longer than {MaxUserNameLength} bytes.", nameof(userName));
			return SrpBuffer(Concat(U32(user.Length), user, new byte[3]));
		}

		/// <summary>
		/// An <c>RSA1</c> envelope: <c>u32 length, u16 0x0100, "RSA1", u16 authtype, u16 field, body</c>.
		/// </summary>
		private static byte[] Rsa1Envelope(ushort authType, ushort field, byte[] body)
		{
			var total = 2 + 4 + 2 + 2 + body.Length;
			return Concat(U32(total), U16(Rsa1Version), Encoding.ASCII.GetBytes("RSA1"), U16(authType), U16(field), body);
		}

		private static byte[] SrpBuffer(byte[] body)
		{
			return Concat(U32(body.Length), body);
		}

		private static byte[] UnwrapSrpBuffer(byte[] buffer, string what)
		{
			if (buffer == null) throw new ArgumentNullException(nameof(buffer));
			if (buffer.Length < 4)
				throw new VncProtocolException(what + " is too short.");
			var length = (long)(uint)(buffer[0] << 24 | buffer[1] << 16 | buffer[2] << 8 | buffer[3]);
			if (length != buffer.Length - 4)
				throw new VncProtocolException($"{what} says {length} bytes but {buffer.Length - 4} came.");
			var body = new byte[buffer.Length - 4];
			Buffer.BlockCopy(buffer, 4, body, 0, body.Length);
			return body;
		}

		private static byte[] Hash(params byte[][] parts)
		{
			using (var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA512)) {
				foreach (var part in parts)
					sha.AppendData(part);
				return sha.GetHashAndReset();
			}
		}

		private static BigInteger FromBigEndian(byte[] bytes)
		{
			return new BigInteger(bytes, isUnsigned: true, isBigEndian: true);
		}

		private static byte[] ToBigEndian(BigInteger value)
		{
			return value.ToByteArray(isUnsigned: true, isBigEndian: true);
		}

		// Left pads a group element to the width of the group.
		private static byte[] Pad(BigInteger value)
		{
			var bytes = ToBigEndian(value);
			if (bytes.Length >= GroupLength) return bytes;
			var padded = new byte[GroupLength];
			Buffer.BlockCopy(bytes, 0, padded, GroupLength - bytes.Length, bytes.Length);
			return padded;
		}

		private static byte[] Lv8(byte[] value)
		{
			if (value.Length > byte.MaxValue) throw new ArgumentException("SRP field too long.", nameof(value));
			return Concat(new[] { (byte)value.Length }, value);
		}

		private static byte[] Lv16(byte[] value)
		{
			if (value.Length > ushort.MaxValue) throw new ArgumentException("SRP field too long.", nameof(value));
			return Concat(U16(value.Length), value);
		}

		private static byte[] U16(int value)
		{
			return new[] { (byte)(value >> 8), (byte)value };
		}

		private static byte[] U32(int value)
		{
			return new[] { (byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value };
		}

		private static byte[] Concat(params byte[][] parts)
		{
			var length = 0;
			foreach (var part in parts) length += part.Length;
			var result = new byte[length];
			var offset = 0;
			foreach (var part in parts) {
				Buffer.BlockCopy(part, 0, result, offset, part.Length);
				offset += part.Length;
			}
			return result;
		}

		private sealed class Cursor
		{
			private readonly byte[] buffer;
			private readonly string what;
			private int position;

			public Cursor(byte[] buffer, string what)
			{
				this.buffer = buffer;
				this.what = what;
			}

			public byte ReadByte()
			{
				return Take(1)[0];
			}

			public ulong ReadUInt64()
			{
				var bytes = Take(8);
				ulong value = 0;
				foreach (var b in bytes) value = value << 8 | b;
				return value;
			}

			public byte[] ReadLv8()
			{
				return Take(ReadByte());
			}

			public byte[] ReadLv16()
			{
				var length = Take(2);
				return Take(length[0] << 8 | length[1]);
			}

			private byte[] Take(int count)
			{
				if (position + count > buffer.Length)
					throw new VncProtocolException(what + " is truncated.");
				var result = new byte[count];
				Buffer.BlockCopy(buffer, position, result, 0, count);
				position += count;
				return result;
			}
		}
	}
}
