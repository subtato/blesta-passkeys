<?php

/**
 * Stored passkeys. A passkey belongs to a Blesta user, and to the hostname it was created on.
 */
class PasskeysCredentials extends AppModel
{
    public function getByCredentialId($credential_id, $rp_id)
    {
        return $this->Record->select()->from('passkeys')
            ->where('credential_hash', '=', hash('sha256', $credential_id))
            ->where('rp_id', '=', $rp_id)
            ->fetch();
    }

    public function getAll($user_id, $rp_id)
    {
        return $this->Record->select()->from('passkeys')
            ->where('user_id', '=', $user_id)
            ->where('rp_id', '=', $rp_id)
            ->order(['date_added' => 'ASC'])
            ->fetchAll();
    }

    /**
     * @param int $user_id
     * @param string $rp_id
     * @param array $credential 'credential_id' (raw bytes), 'public_key' (PEM), 'sign_count'
     * @param string $name
     */
    public function add($user_id, $rp_id, array $credential, $name)
    {
        $this->Record->insert('passkeys', [
            'user_id' => $user_id,
            'rp_id' => $rp_id,
            'credential_hash' => hash('sha256', $credential['credential_id']),
            'credential_id' => base64_encode($credential['credential_id']),
            'public_key' => $credential['public_key'],
            'sign_count' => $credential['sign_count'],
            'name' => $name,
            'date_added' => date('Y-m-d H:i:s')
        ]);
    }

    public function used($id, $sign_count)
    {
        $this->Record->where('id', '=', $id)
            ->update('passkeys', ['sign_count' => $sign_count, 'date_last_used' => date('Y-m-d H:i:s')]);
    }

    public function delete($id, $user_id)
    {
        $this->Record->from('passkeys')->where('id', '=', $id)->where('user_id', '=', $user_id)->delete();
    }

    public function deleteAll($user_id)
    {
        $this->Record->from('passkeys')->where('user_id', '=', $user_id)->delete();
    }
}
