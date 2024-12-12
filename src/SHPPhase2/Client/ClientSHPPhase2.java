package SHPPhase2.Client;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.FileReader;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.DHParameterSpec;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PBEParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Hex;

import SHPPhase2.Server.UserDatabase;
import SHPPhase2.Server.UserDatabase.User;

import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.security.MessageDigest;

public class ClientSHPPhase2 {
    private String serverHost = "127.0.0.1";
    private Map<String, String> keyDetails;
    private Map<String, String> serverPublicDetails;
    private Map<String, String> mapCryptoConfig;
    private int sequenceNumber = 0; // Used to track message sequence
    private int headerSize = 32;
    private int msgType3Size = 0;
    private int nonceSize = 16;
    private static BigInteger g512 = new BigInteger(
            "153d5d6172adb43045b68ae8e1de1070b6137005686d29d3d73a7"
                    + "749199681ee5b212c9b96bfdcfa5b20cd5e3fd2044895d609cf9b"
                    + "410b7a0f12ca1cb9a428cc",
            16);
    private static BigInteger p512 = new BigInteger(
            "9494fec095f3b85ee286542b3836fc81a5dd0a0349b4c239dd387"
                    + "44d488cf8e31db8bcb7d33b41abb9e5a33cca9144b1cef332c94b"
                    + "f0573bf047a3aca98cdf3b",
            16);

    public ClientSHPPhase2(String userID, String password, String server, int tcpPort, String fileName, String udp_port)
            throws Exception {
        this.serverHost = server;
        shpPhase2(userID, password, tcpPort, fileName, udp_port);
    }

    public ClientSHPPhase2(String userID, String password, int tcpPort, String fileName, String udp_port)
            throws Exception {
        shpPhase2(userID, password, tcpPort, fileName, udp_port);
    }

    private void shpPhase2(String userID, String password, int tcpPort, String fileName, String udp_port)
            throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        this.keyDetails = readKeyDetails("SHPPhase2/Client/ClientEECKeyPair.sec");
        this.serverPublicDetails = readKeyDetails("SHPPhase2/Client/ServerEECPubKey.txt");

        // Step 1: Connect to the server
        Socket serverSocket = new Socket(serverHost, tcpPort);
        DataInputStream in = new DataInputStream(serverSocket.getInputStream());
        DataOutputStream out = new DataOutputStream(serverSocket.getOutputStream());

        UserDatabase db = new UserDatabase();

        // Step 2: Send Message 1 (userID)
        out.writeUTF(userID);

        // Step 3: Process Message 2 (Receive Nonces)
        byte[] nonce1 = in.readNBytes(nonceSize);
        byte[] nonce2 = in.readNBytes(nonceSize);
        byte[] nonce3 = in.readNBytes(nonceSize);
        System.out.println(
                "Nonces: " + Hex.toHexString(nonce1) + ", " + Hex.toHexString(nonce2) + ", " + Hex.toHexString(nonce3));

        byte[] nonce4 = createNonce();

        this.msgType3Size = 0;

        // Step 4: Send Message 3 (PBE, Signature, HMAC)
        User u = db.getUser(userID);

        String msg = createMsg(fileName, userID, incrementNonce(nonce3), nonce4, udp_port);
        System.out.println(msg);

        PrivateKey privateKey = getPrivateKey(keyDetails.get("PrivateKey"));

        int nonce2AsInt = ByteBuffer.wrap(nonce2).getInt();
        nonce2AsInt = Math.abs(nonce2AsInt);
        nonce2AsInt = nonce2AsInt / 65536;
        System.out.println("\nNonce2Int: " + nonce2AsInt);

        Key PBEHkey = derivePBEHKey(u.getPassword(), u.getSalt().getBytes(), nonce2AsInt);

        byte[] encryptedPassword = passwordBasedEncryption(msg, PBEHkey, u.getSalt().getBytes(), nonce2AsInt);
        byte[] encryptedPasswordHeader = createHeader(encryptedPassword.length);
        this.msgType3Size += encryptedPassword.length;

        DHParameterSpec dhParams = new DHParameterSpec(p512, g512);
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("DH", "BC");
        keyGen.initialize(dhParams);
        KeyPair clientPair = keyGen.generateKeyPair();
        PrivateKey clientPrivKey = clientPair.getPrivate();
        PublicKey clientPubKey = clientPair.getPublic();
        byte[] ydhClient = clientPubKey.getEncoded();
        byte[] ydhClientHeader = createHeader(ydhClient.length);
        this.msgType3Size += ydhClient.length;

        String msgWithDH = msg + "||" + Hex.toHexString(ydhClient);
        System.out.println("\nMsgWithDH: " + msgWithDH);

        byte[] signature = sign(msgWithDH, privateKey);
        byte[] signatureHeader = createHeader(signature.length);
        this.msgType3Size += signature.length;

        byte[] hmac = computeHMAC(msgWithDH.getBytes(), PBEHkey);
        byte[] hmacHeader = createHeader(hmac.length);
        this.msgType3Size += hmac.length;

        System.out.println("\nEncrypted Password Header: " + Hex.toHexString(encryptedPasswordHeader));
        out.write(encryptedPasswordHeader);
        System.out.println("\nEncrypted Password: " + Hex.toHexString(encryptedPassword));
        out.write(encryptedPassword);

        System.out.println("\nYDH Client Header: " + Hex.toHexString(ydhClientHeader));
        out.write(ydhClientHeader);
        System.out.println("\nYDH Client: " + Hex.toHexString(ydhClient));
        out.write(ydhClient);

        System.out.println("\nSignature Header: " + Hex.toHexString(signatureHeader));
        out.write(signatureHeader);
        System.out.println("\nSignature: " + Hex.toHexString(signature));
        out.write(signature);

        System.out.println("\nHMAC Header: " + Hex.toHexString(hmacHeader));
        out.write(hmacHeader);
        System.out.println("\nHMAC: " + Hex.toHexString(hmac));
        out.write(hmac);

        // Step 5: Process Message 4
        System.out.println("\n\nMessage 4");
        int msgType4Size = 0;
        byte[] pubKeyClientHeader = in.readNBytes(headerSize);
        byte[] pubKeyClient = in.readNBytes(nbrBytesToRead(pubKeyClientHeader));
        msgType4Size += pubKeyClient.length;
        System.out.println("\nPublic Key Client: " + Hex.toHexString(pubKeyClient));

        byte[] ydhServerHeader = in.readNBytes(headerSize);
        byte[] ydhServer = in.readNBytes(nbrBytesToRead(ydhServerHeader));
        msgType4Size += ydhServer.length;
        System.out.println("\nYDH Server: " + Hex.toHexString(ydhServer));

        byte[] digitalSigServerHeader = in.readNBytes(headerSize);
        byte[] digitalSigServer = in.readNBytes(nbrBytesToRead(digitalSigServerHeader));
        msgType4Size += digitalSigServer.length;
        System.out.println("\nDigital Signature Server: " + Hex.toHexString(digitalSigServer));

        byte[] hmac4Header = in.readNBytes(headerSize);
        byte[] hmac4 = in.readNBytes(nbrBytesToRead(hmac4Header));
        msgType4Size += hmac4.length;
        System.out.println("\nHMAC4: " + Hex.toHexString(hmac4));

        byte[] pubKeyDecrypted = decryptWithPrivateKey(pubKeyClient, privateKey);
        System.out.println("\nDecrypted Public Key: " + Hex.toHexString(pubKeyDecrypted));
        PublicKey publicKey = getPublicKey(serverPublicDetails.get("PublicKey"));
        String msgInPubKeyDecrypted = new String(pubKeyDecrypted, StandardCharsets.UTF_8);
        System.out.println("\nMessage in Public Key Decrypted: " + msgInPubKeyDecrypted);

        String[] msgSplit = msgInPubKeyDecrypted.split("\\|\\|");
        String confirmation = msgSplit[0];
        String nonce4plus1 = msgSplit[1];
        String nonce5 = msgSplit[2];
        String cryptoConfig = msgSplit[3];
        String newMsgInPubKeyDecrypted = confirmation + "||" + userID + "||" + nonce4plus1 + "||" + nonce5 + "||"
                + cryptoConfig + "||" + Hex.toHexString(ydhServer);
        System.out.println("\nNew Message in Public Key Decrypted: " + newMsgInPubKeyDecrypted);

        // Map<String, byte[]> payloadType4 = getMsgType4Payload(msgType4Size,
        // pubKeyDecrypted);

        if (!verify(newMsgInPubKeyDecrypted.getBytes("UTF-8"), digitalSigServer, publicKey)) {
            throw new SecurityException("Server signature verification failed.");
        }

        if (!validateHMAC(PBEHkey, newMsgInPubKeyDecrypted.getBytes(), hmac4)) {
            throw new SecurityException("Hmac verification failed.");
        }

        // Step 6: Send Message 5 (PBE, Signature, HMAC)
        System.out.println("\n\nMessage 5");

        // Step 6.1: Prepare the payload for Message 5
        String go = "GO";
        byte[] nonce5plus1 = incrementNonce(Hex.decode(nonce5));
        System.out.println("\nNonce5: " + nonce5);
        System.out.println("\nNonce5plus1: " + Hex.toHexString(nonce5plus1));
        String message5Payload = go + "||" + Hex.toHexString(nonce5plus1);
        System.out.println("\nMessage 5 Payload: " + message5Payload);

        byte[] decodedCryptoConfig = Hex.decode(cryptoConfig);
        this.mapCryptoConfig = parseConfigBytes(decodedCryptoConfig);
        System.out.println("\nCrypto Config: " + this.mapCryptoConfig);

        // Step 6.2: Encrypt the payload with the server's public key
        // byte[] encryptedMessage5Payload =
        // encryptWithClientPublicKey(message5Payload.getBytes(), publicKey);
        /*
         * String encKey = mapCryptoConfig.get("SYMMETRIC_KEY");
         * String encryptionAlgorithm = mapCryptoConfig.get("CONFIDENTIALITY");
         * String rawIV = mapCryptoConfig.get("IV");
         * SecretKeySpec encryptionKey = new SecretKeySpec(hexStringToByteArray(encKey),
         * encryptionAlgorithm.split("/")[0]);
         * Cipher cipher = Cipher.getInstance(encryptionAlgorithm, "BC");
         */
        String integrity = mapCryptoConfig.get("INTEGRITY");
        SecretKeySpec hmacKey = null;
        Mac mac = null;
        MessageDigest digest = null;
        if (integrity.equals("HMAC")) {
            String macAlgorithm = mapCryptoConfig.get("MAC");
            String macKey = mapCryptoConfig.get("MACKEY");
            hmacKey = new SecretKeySpec(hexStringToByteArray(macKey), macAlgorithm);
            mac = Mac.getInstance(macAlgorithm);
            mac.init(hmacKey);
        } else if (integrity.equals("H")) {
            try {
                String HAlgorithm = mapCryptoConfig.get("H");
                digest = MessageDigest.getInstance(HAlgorithm);
            } catch (NoSuchAlgorithmException e) {
                throw new RuntimeException(e);
            }
        }

        /*
         * byte[] encryptedMessage5Payload = encryptWithSharedKey(cipher,
         * message5Payload.getBytes(), encryptionAlgorithm, encryptionKey, rawIV);
         * byte[] encryptedPayloadHeader = createHeader("encryptedPayload",
         * encryptedMessage5Payload.length);
         */
        KeyAgreement clientKeyAgree = KeyAgreement.getInstance("DH", "BC");
        KeyFactory keyFactory = KeyFactory.getInstance("DH", "BC");
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(ydhServer);
        PublicKey serverPubKeyRestored = keyFactory.generatePublic(keySpec);
        clientKeyAgree.init(clientPrivKey);
        clientKeyAgree.doPhase(serverPubKeyRestored, true);
        byte[] clientShared = null;
        if (mac != null) {
            clientShared = mac.doFinal(clientKeyAgree.generateSecret());
        } else {
            clientShared = digest.digest(clientKeyAgree.generateSecret());
        }

        int keyLength = 32;
        int ivLength = 16;
        byte[] encryptionKeyBytes = Arrays.copyOfRange(clientShared, 0, keyLength);
        byte[] ivBytes = Arrays.copyOfRange(clientShared, keyLength, keyLength + ivLength);

        SecretKeySpec encryptionKey = new SecretKeySpec(encryptionKeyBytes, "AES");
        IvParameterSpec ivSpec = new IvParameterSpec(ivBytes);

        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding", "BC");
        cipher.init(Cipher.ENCRYPT_MODE, encryptionKey, ivSpec);
        byte[] encryptedMessage5Payload = cipher.doFinal(message5Payload.getBytes());
        byte[] encryptedPayloadHeader = createHeader(encryptedMessage5Payload.length);

        // Step 6.3: Generate HMAC for the encrypted payload
        // byte[] message5HMAC = computeHMAC(encryptedMessage5Payload, PBEHkey);
        byte[] message5HMAC = null;
        if (mac != null) {
            message5HMAC = mac.doFinal(encryptedMessage5Payload);
        } else {
            message5HMAC = digest.digest(encryptedMessage5Payload);
        }
        message5HMAC = Hex.encode(message5HMAC);
        byte[] hmacHeaderSyncronization = createHeader(message5HMAC.length);

        // Step 6.4: Send Message 5
        System.out.println("\nEncrypted Payload Header: " + Hex.toHexString(encryptedPayloadHeader));
        out.write(encryptedPayloadHeader);
        System.out.println("\nEncrypted Payload: " + Hex.toHexString(encryptedMessage5Payload));
        out.write(encryptedMessage5Payload);
        System.out.println("\nHMAC Header: " + Hex.toHexString(hmacHeader));
        out.write(hmacHeaderSyncronization);
        System.out.println("\nHMAC: " + Hex.toHexString(message5HMAC));
        out.write(message5HMAC);

        System.out.println("\nMessage 5 Sent Successfully.");

    }

    public Map<String, String> getCryptoConfig() {
        return mapCryptoConfig;
    }

    private Map<String, String> parseConfigBytes(byte[] configBytes) {
        Map<String, String> config = new HashMap<>();
        String content = new String(configBytes, StandardCharsets.UTF_8);

        // Split the content into lines
        String[] lines = content.split("\\r?\\n");
        for (String line : lines) {
            if (line.trim().isEmpty())
                continue; // Skip empty lines
            String[] parts = line.split(":", 2); // Split only at the first colon
            if (parts.length == 2) {
                config.put(parts[0].trim(), parts[1].trim());
            } else {
                System.err.println("Skipping invalid line: " + line);
            }
        }
        return config;
    }

    private byte[] decryptWithPrivateKey(byte[] encryptedMessage, PrivateKey privateKey) throws Exception {
        Cipher cipher = Cipher.getInstance("ECIES");
        cipher.init(Cipher.DECRYPT_MODE, privateKey);
        return cipher.doFinal(encryptedMessage);
    }

    private static byte[] sign(String data, PrivateKey privateKey) throws Exception {
        Signature signature = Signature.getInstance("SHA256withECDSA", "BC");
        signature.initSign(privateKey);
        signature.update(data.getBytes());
        return Hex.encode(signature.sign());
    }

    private static boolean verify(byte[] decryptedMsg, byte[] signature, PublicKey publicKey) throws Exception {
        Signature sig = Signature.getInstance("SHA256withECDSA", "BC");
        sig.initVerify(publicKey);
        sig.update(decryptedMsg);
        return sig.verify(Hex.decode(signature));
    }

    private byte[] passwordBasedEncryption(String msg, Key key, byte[] salt, int iterationCount) throws Exception {
        return encryptPBEH(msg, key, salt, iterationCount);
    }

    public static Key derivePBEHKey(String password, byte[] salt, int iterationCount) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, iterationCount, 256);
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBEWITHSHA256AND192BITAES-CBC-BC", "BC");
        return factory.generateSecret(spec);
    }

    public static byte[] encryptPBEH(String plaintext, Key key, byte[] salt, int iterationCount) throws Exception {
        Cipher cipher = Cipher.getInstance("PBEWITHSHA256AND192BITAES-CBC-BC", "BC");
        PBEParameterSpec pbeSpec = new PBEParameterSpec(salt, iterationCount);
        cipher.init(Cipher.ENCRYPT_MODE, key, pbeSpec);
        byte[] ciphertext = cipher.doFinal(plaintext.getBytes());
        System.out.println("Encrypting: " + plaintext);
        System.out.println("Ciphertext: " + ciphertext);
        return ciphertext;
    }

    public static String decryptPBEH(String ciphertext, Key key, byte[] salt, int iterationCount) throws Exception {
        Cipher cipher = Cipher.getInstance("PBEWITHSHA256AND192BITAES-CBC-BC", "BC");
        PBEParameterSpec pbeSpec = new PBEParameterSpec(salt, iterationCount);
        System.out.println("Decrypting: " + ciphertext);
        System.out.println("CipherText: " + Hex.decode(ciphertext));
        cipher.init(Cipher.DECRYPT_MODE, key, pbeSpec);
        byte[] plaintext = cipher.doFinal(Hex.decode(ciphertext));
        return new String(plaintext);
    }

    private byte[] computeHMAC(byte[] msg, Key key) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        byte[] keyEncoded = key.getEncoded();
        SecretKeySpec secretKeySpec = new SecretKeySpec(keyEncoded, "HmacSHA256");
        mac.init(secretKeySpec);
        byte[] hmac = mac.doFinal(msg);
        return Hex.encode(hmac);
    }

    public static boolean validateHMAC(Key key, byte[] message, byte[] receivedHMAC) throws Exception {
        byte[] keyEncoded = key.getEncoded();
        SecretKeySpec keySpec = new SecretKeySpec(keyEncoded, "HmacSHA256");
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(keySpec);
        byte[] computedHMAC = mac.doFinal(message);
        computedHMAC = Hex.encode(computedHMAC);

        System.out.println("computedHmac = " + Hex.toHexString(computedHMAC));
        System.out.println("receivedHmac = " + Hex.toHexString(receivedHMAC));

        return Hex.toHexString(computedHMAC).equals(Hex.toHexString(receivedHMAC));
    }

    private Map<String, byte[]> getMsgType4Payload(int msgType3Size, byte[] decryptedMsg) {
        Map<String, byte[]> map = new HashMap<>();
        int srcPos = 0;

        byte[] msgType3 = new byte[msgType3Size];
        System.arraycopy(decryptedMsg, srcPos, msgType3, 0, msgType3Size);
        map.put("msgType3", msgType3);
        srcPos += msgType3Size;

        byte[] nonce4 = new byte[nonceSize];
        System.arraycopy(decryptedMsg, srcPos, nonce4, 0, nonceSize);
        map.put("nonce4", nonce4);
        srcPos += nonceSize;

        byte[] nonce5 = new byte[nonceSize];
        System.arraycopy(decryptedMsg, srcPos, nonce5, 0, nonceSize);
        map.put("nonce5", nonce5);
        srcPos += nonceSize;

        int configLen = decryptedMsg.length - srcPos;
        byte[] config = new byte[configLen];
        System.arraycopy(decryptedMsg, srcPos, config, 0, configLen);
        map.put("config", config);

        return map;
    }

    // Helper method to convert int to byte array
    private byte[] intToByteArray(int value) {
        return new byte[] {
                (byte) (value >> 24),
                (byte) (value >> 16),
                (byte) (value >> 8),
                (byte) value
        };
    }

    // Helper method to convert byte array to int
    private int byteArrayToInt(byte[] b) {
        return (b[0] << 24) + ((b[1] & 0xFF) << 16) + ((b[2] & 0xFF) << 8) + (b[3] & 0xFF);
    }

    private byte[] createNonce() {
        return SecureRandom.getSeed(nonceSize);
    }

    private String createMsg(String fileName, String userID, byte[] nonce1, byte[] nonce2, String udp_port) {
        return fileName + "||" + userID + "||" + Hex.toHexString(nonce1) + "||" + Hex.toHexString(nonce2) + "||"
                + udp_port;
    }

    private int generateCounter() {
        return new SecureRandom().nextInt(Integer.MAX_VALUE);
    }

    private byte[] generateNonce() {
        byte[] nonce = new byte[16];
        new SecureRandom().nextBytes(nonce);
        return nonce;
    }

    private byte[] incrementNonce(byte[] nonce) {
        int n = byteArrayToInt(nonce) + 1;

        return intToByteArray(n);
    }

    private PublicKey getPublicKey(String publicKeyString) throws Exception {
        byte[] publicKeyBytes = Hex.decode(publicKeyString);
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(publicKeyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance("EC");
        return keyFactory.generatePublic(keySpec);
    }

    private PrivateKey getPrivateKey(String privateKeyString) throws Exception {
        byte[] privateKeyBytes = Hex.decode(privateKeyString);
        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(privateKeyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance("EC");
        return keyFactory.generatePrivate(keySpec);
    }

    private Map<String, String> readKeyDetails(String filePath) {
        Map<String, String> keyDetails = new HashMap<>();
        try (BufferedReader reader = new BufferedReader(new FileReader(filePath))) {
            String line;
            while ((line = reader.readLine()) != null) {
                // Split the line into key and value based on ": "
                String[] parts = line.split(": ", 2);
                if (parts.length == 2) {
                    keyDetails.put(parts[0].trim(), parts[1].trim());
                }
            }
        } catch (IOException e) {
            e.printStackTrace();
        }
        return keyDetails;
    }

    private byte[] createHeader(int len) {
        // Ensure the string fits in 32 bytes
        /*
        byte[] stringBytes = str.getBytes(StandardCharsets.UTF_8);
        if (stringBytes.length > headerSize / 2) {
            throw new IllegalArgumentException("String is too long to fit in 16 bytes");
        }
        */

        String version = "0001";
        String protocolRelease = "0002";
        String msgType = "type0001";

        // Create a byte array of length 32
        byte[] result = new byte[headerSize];

        // Copy the string bytes into the first 16 bytes
        System.arraycopy(version.getBytes(), 0, result, 0, 4);
        System.arraycopy(protocolRelease.getBytes(), 0, result, 4, 4);
        System.arraycopy(msgType.getBytes(), 0, result, 8, 8);

        // Convert the integer to 4 bytes and put it in the second half
        byte[] intBytes = intToByteArray(len);
        System.arraycopy(intBytes, 0, result, headerSize / 2, intBytes.length);

        // The remaining bytes in both sections will be 0-filled by default
        return result;
    }

    private int nbrBytesToRead(byte[] header) {
        byte[] intBytes = new byte[headerSize / 2];
        System.arraycopy(header, headerSize / 2, intBytes, 0, intBytes.length);

        return byteArrayToInt(intBytes);
    }

    public byte[] encryptWithSharedKey(Cipher cipher, byte[] data, String encryptionAlgorithm,
            SecretKeySpec encryptionKey, String rawIV) throws Exception {
        String[] cipherConf = encryptionAlgorithm.split("/");
        AlgorithmParameterSpec params = null;
        String paramType = cipherConf[1];
        if (paramType.equals("GCM")) {
            params = getGCMParams(rawIV);
        } else {
            params = getStandardParams(rawIV);
        }
        if (paramType.equals("ECB"))
            cipher.init(Cipher.ENCRYPT_MODE, encryptionKey);
        else
            cipher.init(Cipher.ENCRYPT_MODE, encryptionKey, params);
        return cipher.doFinal(data);
    }

    private AlgorithmParameterSpec getStandardParams(String rawIV) {
        IvParameterSpec ivParameterSpec = new IvParameterSpec(hexStringToByteArray(rawIV));
        return ivParameterSpec;
    }

    private GCMParameterSpec getGCMParams(String rawIV) {
        byte[] iv = hexStringToByteArray(rawIV);
        GCMParameterSpec gcmParameterSpec = new GCMParameterSpec(128, iv);
        return gcmParameterSpec;
    }

    public static byte[] hexStringToByteArray(String hex) {
        int length = hex.length();
        byte[] byteArray = new byte[(length / 2)];

        for (int i = 0; i < length; i += 2) {
            byteArray[i
                    / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4) + Character.digit(hex.charAt(i + 1), 16));
        }
        return byteArray;
    }

}
