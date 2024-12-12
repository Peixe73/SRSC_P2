private byte[] createHeader(String str, int len) {
        // Ensure the string fits in 32 bytes
        byte[] stringBytes = str.getBytes(StandardCharsets.UTF_8);
        if (stringBytes.length > headerSize / 2) {
            throw new IllegalArgumentException("String is too long to fit in 32 bytes");
        }

        String version = "0001";
        String protocolRelease = "0002";
        String msgType = "type";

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