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
	/// Apple Remote Desktop authentication (RFB security type 30), as offered by macOS Screen Sharing.
	/// It lets the client log in with a macOS user name and password instead of a separate VNC password.
	/// </summary>
	/// <remarks>
	/// The scheme is not publicly documented by Apple. This follows the implementations in
	/// libvncclient (HandleARDAuth) and gtk-vnc:
	/// <list type="number">
	/// <item>The server sends a 2 byte generator, a 2 byte key length, the prime modulus and its public key
	/// (both key length bytes, big endian).</item>
	/// <item>The client generates its own Diffie-Hellman key pair and computes the shared secret.</item>
	/// <item>The MD5 hash of the shared secret is used as an AES-128 key to encrypt a 128 byte block that holds
	/// the user name (first 64 bytes) and password (last 64 bytes), each null terminated and padded with random bytes.</item>
	/// <item>The client sends the 128 byte cipher text followed by its public key (key length bytes).</item>
	/// </list>
	/// </remarks>
	public static class AppleRemoteDesktopAuthentication
	{
		/// <summary>
		/// The RFB security type number used by Apple Remote Desktop authentication.
		/// </summary>
		public const byte SecurityType = 30;

		private const int CredentialFieldLength = 64;
		private const int MinimumPrimeBits = 512;
		private const int MaximumPrimeBits = 8192;

		/// <summary>
		/// Builds the client's answer to the server's Diffie-Hellman parameters.
		/// </summary>
		/// <param name="generator">The generator sent by the server.</param>
		/// <param name="prime">The prime modulus sent by the server (big endian).</param>
		/// <param name="serverPublicKey">The server's public key (big endian, same length as <paramref name="prime"/>).</param>
		/// <param name="userName">The macOS user name.</param>
		/// <param name="password">The macOS user's password.</param>
		/// <returns>The 128 byte cipher text followed by the client's public key, ready to be sent to the server.</returns>
		public static byte[] CreateResponse(ushort generator, byte[] prime, byte[] serverPublicKey, string userName, string password)
		{
			if (prime == null) throw new ArgumentNullException(nameof(prime));
			if (serverPublicKey == null) throw new ArgumentNullException(nameof(serverPublicKey));
			if (userName == null) throw new ArgumentNullException(nameof(userName));
			if (password == null) throw new ArgumentNullException(nameof(password));
			if (prime.Length == 0 || serverPublicKey.Length != prime.Length)
				throw new VncProtocolException("Invalid Apple Remote Desktop key exchange parameters received from the server.");

			var keyLength = prime.Length;
			var p = FromBigEndian(prime);

			// macOS uses 1024 bits or more. A tiny modulus leaves no usable private key and would give the
			// credentials away; an enormous one would block the caller in the exponentiation.
			var bits = p.GetBitLength();
			if (bits < MinimumPrimeBits || bits > MaximumPrimeBits)
				throw new VncProtocolException($"The server sent a {bits} bit prime for Apple Remote Desktop authentication.");
			var serverKey = FromBigEndian(serverPublicKey);
			if (p <= 3 || serverKey <= 1 || serverKey >= p - 1)
				throw new VncProtocolException("Invalid Apple Remote Desktop key exchange parameters received from the server.");

			var privateKey = CreatePrivateKey(p, keyLength);
			var clientPublicKey = BigInteger.ModPow(generator, privateKey, p);
			var sharedSecret = BigInteger.ModPow(serverKey, privateKey, p);

			byte[] aesKey;
			using (var md5 = MD5.Create())
				aesKey = md5.ComputeHash(ToBigEndian(sharedSecret, keyLength));

			var credentials = new byte[CredentialFieldLength * 2];
			RandomNumberGenerator.Fill(credentials);
			WriteCredentialField(credentials, 0, userName, nameof(userName));
			WriteCredentialField(credentials, CredentialFieldLength, password, nameof(password));

			byte[] cipherText;
			using (var aes = Aes.Create())
			{
				aes.Mode = CipherMode.ECB;
				aes.Padding = PaddingMode.None;
				aes.Key = aesKey;
				using (var encryptor = aes.CreateEncryptor())
					cipherText = encryptor.TransformFinalBlock(credentials, 0, credentials.Length);
			}
			Array.Clear(credentials, 0, credentials.Length);

			var response = new byte[cipherText.Length + keyLength];
			Buffer.BlockCopy(cipherText, 0, response, 0, cipherText.Length);
			Buffer.BlockCopy(ToBigEndian(clientPublicKey, keyLength), 0, response, cipherText.Length, keyLength);
			return response;
		}

		private static void WriteCredentialField(byte[] buffer, int offset, string value, string parameterName)
		{
			var bytes = Encoding.UTF8.GetBytes(value);
			// One byte is needed for the terminating null.
			if (bytes.Length >= CredentialFieldLength)
				throw new ArgumentException($"Apple Remote Desktop authentication supports at most {CredentialFieldLength - 1} bytes (UTF-8) for the {parameterName}.", parameterName);
			Buffer.BlockCopy(bytes, 0, buffer, offset, bytes.Length);
			buffer[offset + bytes.Length] = 0;
		}

		private static BigInteger CreatePrivateKey(BigInteger prime, int keyLength)
		{
			var bytes = new byte[keyLength];
			BigInteger key;
			do
			{
				RandomNumberGenerator.Fill(bytes);
				key = FromBigEndian(bytes) % (prime - 2);
			} while (key < 2);
			return key;
		}

		internal static BigInteger FromBigEndian(byte[] value)
		{
			return new BigInteger(value, isUnsigned: true, isBigEndian: true);
		}

		internal static byte[] ToBigEndian(BigInteger value, int length)
		{
			var bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
			if (bytes.Length > length)
				throw new VncProtocolException("Apple Remote Desktop key does not fit into the negotiated key length.");
			if (bytes.Length == length) return bytes;

			// Left pad with zeros to the negotiated key length.
			var padded = new byte[length];
			Buffer.BlockCopy(bytes, 0, padded, length - bytes.Length, bytes.Length);
			return padded;
		}
	}
}
