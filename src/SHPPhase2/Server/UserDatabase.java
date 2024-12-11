package SHPPhase2.Server;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

public class UserDatabase {

	private List<User> users;

	public UserDatabase() {
		try {
			users = readUserDatabase("SHPPhase2/Server/userdatabase.txt");
		} catch (IOException e) {
			e.printStackTrace();
		}
		// Print all users
        /*
		for (User user : users) {
			System.out.println(user);
		}
        */
	}

    // User class to store each user entry
    public static class User {
        private String userId;
        private String hashedPassword;
        private String salt;
        private String publicKey;

        User(String userId, String hashedPassword, String salt, String publicKey) {
            this.userId = userId;
            this.hashedPassword = hashedPassword;
            this.salt = salt;
            this.publicKey = publicKey;
        }

        @Override
        public String toString() {
            return "User{" +
                    "userId='" + userId + '\'' +
                    ", hashedPassword='" + hashedPassword + '\'' +
                    ", salt='" + salt + '\'' +
                    ", publicKey='" + publicKey + '\'' +
                    '}';
        }

        public String getPassword(){
            return hashedPassword;
        }

        public String getSalt(){
            return salt;
        }

        public String getUserId() {
            return userId;
        }

        public String getPublicKey() {
            return publicKey;
        }
    }

    // Method to read the user database file
    public static List<User> readUserDatabase(String filePath) throws IOException {
        List<User> users = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(new FileReader(filePath))) {
            String line;
            while ((line = reader.readLine()) != null) {
                String[] parts = line.split(" : ");
                if (parts.length != 4) {
                    throw new IOException("Invalid file format.");
                }
                String userId = parts[0].trim();
                String hashedPassword = parts[1].trim();
                String salt = parts[2].trim();
                String publicKey = parts[3].trim();
                users.add(new User(userId, hashedPassword, salt, publicKey));
            }
        }
        return users;
    }

	public User getUser(String userId) {
		for (User user : users) {
			if (user.userId.equals(userId)) {
				return user;
			}
		}
		return null;
	}

	// Example of Use
    public static void main(String[] args) {
        try {
            String filePath = "SHPPhase2/Server/userdatabase.txt";
            List<User> users = readUserDatabase(filePath);

            // Print all users
            for (User user : users) {
                System.out.println(user);
            }
        } catch (IOException e) {
            e.printStackTrace();
        }
    }

}
