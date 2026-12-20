package io.github.cassio.ms_auth.domain.user;

public class UserAlreadyExistsException extends RuntimeException {

    private UserAlreadyExistsException(String message) {
        super(message);
    }

    public static UserAlreadyExistsException usernameInUse() {
        return new UserAlreadyExistsException("The username is already in use.");
    }

    public static UserAlreadyExistsException emailInUse() {
        return new UserAlreadyExistsException("The email is already in use.");
    }

    public static UserAlreadyExistsException usernameOrEmailInUse() {
        return new UserAlreadyExistsException("The username or email is already in use.");
    }
}
