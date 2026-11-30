package io.phasetwo.keycloak.kms.aws.credentials;

import io.phasetwo.keycloak.kms.aws.AwsCredentials;
import io.phasetwo.keycloak.kms.aws.AwsCredentialsProvider;
import io.phasetwo.keycloak.kms.spi.KmsException;
import lombok.extern.jbosslog.JBossLog;

/**
 * Credentials given directly in the extension's configuration.
 *
 * <p>Documented, supported, and discouraged: putting a long-lived AWS secret in the Keycloak
 * configuration to protect keys in the Keycloak database moves the problem rather than solving it.
 * It exists because some environments genuinely have no role to assume.
 *
 * <p>They come either as one option, {@code staticCredentials} ({@code
 * <access-key-id>:<secret-access-key>[:<session-token>]}), or as separate {@code accessKeyId},
 * {@code secretAccessKey} and {@code sessionToken}. The single option exists for rotation: where
 * each configuration change restarts Keycloak, changing the id and the secret one at a time starts
 * a server with the new id and the old secret, which cannot reach the key and refuses to start. One
 * option changes both at once. It wins over the separate options, so a server can move from one
 * form to the other through restarts that each start with a working pair.
 */
@JBossLog
public class StaticCredentialsProvider implements AwsCredentialsProvider {

  private static final String NAME = "static-config";

  private final AwsCredentials credentials;

  public StaticCredentialsProvider(
      String accessKeyId, String secretAccessKey, String sessionToken) {
    this.credentials =
        accessKeyId == null
                || accessKeyId.isBlank()
                || secretAccessKey == null
                || secretAccessKey.isBlank()
            ? null
            : new AwsCredentials(accessKeyId, secretAccessKey, sessionToken, null, NAME);
  }

  /**
   * From the extension's configuration: the single option if it is set, otherwise the separate
   * ones.
   *
   * @throws KmsException if the single option is set but malformed. The message never contains the
   *     value.
   */
  public static StaticCredentialsProvider fromConfig(
      String staticCredentials, String accessKeyId, String secretAccessKey, String sessionToken) {
    if (!present(staticCredentials)) {
      return new StaticCredentialsProvider(accessKeyId, secretAccessKey, sessionToken);
    }
    if (present(accessKeyId) || present(secretAccessKey) || present(sessionToken)) {
      log.warn(
          "kms: --spi-kms--aws--static-credentials is set, so --spi-kms--aws--access-key-id,"
              + " --secret-access-key and --session-token are ignored. Remove them.");
    }
    // AWS access key ids, secret access keys and session tokens never contain ':'.
    String[] parts = staticCredentials.strip().split(":", -1);
    if (parts.length < 2 || parts.length > 3 || parts[0].isBlank() || parts[1].isBlank()) {
      throw new KmsException(
          "--spi-kms--aws--static-credentials must be <access-key-id>:<secret-access-key>, with an"
              + " optional :<session-token>. The value given has "
              + parts.length
              + (parts.length == 1 ? " part." : " parts, or an empty access key id or secret."));
    }
    return new StaticCredentialsProvider(
        parts[0], parts[1], parts.length == 3 && present(parts[2]) ? parts[2] : null);
  }

  private static boolean present(String s) {
    return s != null && !s.isBlank();
  }

  @Override
  public AwsCredentials resolveOrNull() {
    return credentials;
  }

  @Override
  public String name() {
    return NAME;
  }
}
