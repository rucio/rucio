# Copyright European Organization for Nuclear Research (CERN) since 2012
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import logging
from typing import TYPE_CHECKING

from flask import Flask, Response, jsonify, request

from rucio.common.constants import ISSUER_ACCOUNT_ALIAS, RBAC_DISABLED_WARNING, RBAC_WARNING_HEADER, HTTPMethod
from rucio.common.exception import (
    AccessDenied,
    AccountNotFound,
    Duplicate,
    InputValidationError,
    RoleAssignmentDisabled,
    RoleAssignmentNotFound,
    RoleInUse,
    RoleLocked,
    RoleNotFound,
    RolePermissionNotFound,
    RoleReserved,
)
from rucio.common.utils import render_json
from rucio.core import role as core_role
from rucio.gateway.role import (
    add_account_role,
    add_role,
    add_role_permission,
    clean_expired_account_roles,
    delete_account_role,
    delete_role,
    delete_role_permission,
    list_account_roles,
    list_role_accounts,
    list_role_permissions,
    list_roles,
    set_account_role_dates,
    update_role,
)
from rucio.web.rest.flaskapi.authenticated_bp import AuthenticatedBlueprint
from rucio.web.rest.flaskapi.v1.common import ErrorHandlingMethodView, generate_http_error_flask, json_parameters, param_get, param_get_bool, response_headers

if TYPE_CHECKING:
    from flask.typing import ResponseReturnValue


class RBACStatus(ErrorHandlingMethodView):
    def get(self) -> 'ResponseReturnValue':
        """
        ---
        summary: Get the RBAC status
        description: |
          Tell whether RBAC is enabled on this instance, e.g. for the client to warn before managing roles.
          While RBAC is disabled, roles can be managed but grant nothing.
        tags:
          - Role
        responses:
          200:
            description: "OK"
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    enabled:
                      description: "Whether RBAC is enabled."
                      type: boolean
          401:
            description: "Invalid Auth Token"
        """
        return jsonify({"enabled": core_role.is_rbac_enabled()}), 200


class RoleList(ErrorHandlingMethodView):
    def get(self) -> 'ResponseReturnValue':
        """
        ---
        summary: List roles
        description: "List every role of the instance."
        tags:
          - Role
        responses:
          200:
            description: "OK"
            content:
              application/json:
                schema:
                  type: array
                  items:
                    type: object
                    properties:
                      role:
                        description: "The name of the role."
                        type: string
                      description:
                        description: "The description of the role."
                        type: string
                        nullable: true
                      assignable:
                        description: "Whether an identity provider may assign the role to, or take it away from, an account."
                        type: boolean
                      locked:
                        description: "Whether the role can only be altered or deleted with `force`."
                        type: boolean
          401:
            description: "Invalid Auth Token"
          403:
            description: "Not allowed to list the roles."
        """
        try:
            roles = list_roles(issuer=request.environ['issuer'], vo=request.environ['vo'])
        except AccessDenied as error:
            return generate_http_error_flask(403, error)

        return jsonify(roles), 200

    def post(self, role_name: str) -> 'ResponseReturnValue':
        """
        ---
        summary: Add a role
        description: "Add a new role, which grants nothing until permissions are granted to it."
        tags:
          - Role
        parameters:
        - name: role_name
          in: path
          description: "The name of the role."
          schema:
            type: string
          style: simple
        requestBody:
          content:
            'application/json':
              schema:
                type: object
                properties:
                  description:
                    description: "The description of the role. An empty description is stored as none."
                    type: string
                  assignable:
                    description: "Whether an identity provider may assign the role to, or take it away from, an account."
                    type: boolean
                    default: true
                  locked:
                    description: "Whether the role can only be altered or deleted with `force`."
                    type: boolean
                    default: true
        responses:
          201:
            description: "Role added"
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    message:
                      type: string
          400:
            description: "Invalid parameters"
          401:
            description: "Invalid Auth Token"
          403:
            description: "Not allowed to add a role, or the role name is reserved"
          409:
            description: "The role already exists"
        """
        parameters = json_parameters(optional=True)
        description = param_get(parameters, 'description', default=None)
        assignable = param_get(parameters, 'assignable', default=True)
        locked = param_get(parameters, 'locked', default=True)

        try:
            add_role(
                role_name,
                issuer=request.environ['issuer'],
                description=description,
                assignable=assignable,
                locked=locked,
                vo=request.environ['vo'],
            )
        except (AccessDenied, RoleReserved) as error:
            return generate_http_error_flask(403, error)
        except InputValidationError as error:
            return generate_http_error_flask(400, error)
        except Duplicate as error:
            return generate_http_error_flask(409, error)

        return jsonify({"message": f"Role '{role_name}' successfully added."}), 201

    def put(self, role_name: str) -> 'ResponseReturnValue':
        """
        ---
        summary: Update a role
        description: |
          Update a role. Only the parameters given in the request body are changed; an empty description clears it.
          Changing the description or the assignable state of a locked role takes `force`. A reserved role cannot be updated.
        tags:
          - Role
        parameters:
        - name: role_name
          in: path
          description: "The name of the role."
          schema:
            type: string
          style: simple
        requestBody:
          content:
            'application/json':
              schema:
                type: object
                properties:
                  description:
                    description: "The new description of the role. An empty description clears it."
                    type: string
                  assignable:
                    description: "Whether an identity provider may assign the role to, or take it away from, an account."
                    type: boolean
                  locked:
                    description: "Whether the role can only be altered or deleted with `force`."
                    type: boolean
                  force:
                    description: "Update the role even if it is locked."
                    type: boolean
                    default: false
        responses:
          200:
            description: "Role updated"
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    message:
                      type: string
          400:
            description: "Invalid parameters"
          401:
            description: "Invalid Auth Token"
          403:
            description: "Not allowed to update the role, or the role is locked or reserved"
          404:
            description: "Role not found"
        """
        parameters = json_parameters()
        description = param_get(parameters, 'description', default=None)
        assignable = param_get(parameters, 'assignable', default=None)
        locked = param_get(parameters, 'locked', default=None)
        force = param_get(parameters, 'force', default=False)

        try:
            update_role(
                role=role_name,
                description=description,
                assignable=assignable,
                locked=locked,
                force=force,
                issuer=request.environ['issuer'],
                vo=request.environ['vo'],
            )
        except (AccessDenied, RoleLocked, RoleReserved) as error:
            return generate_http_error_flask(403, error)
        except InputValidationError as error:
            return generate_http_error_flask(400, error)
        except RoleNotFound as error:
            return generate_http_error_flask(404, error)

        return jsonify({"message": f"Role '{role_name}' successfully updated."}), 200

    def delete(self, role_name: str) -> 'ResponseReturnValue':
        """
        ---
        summary: Delete a role
        description: |
          Delete a role. A role still assigned to accounts, or locked, is only deleted with `force`, which also
          removes it from those accounts and drops its permissions. A reserved role cannot be deleted.
        tags:
          - Role
        parameters:
        - name: role_name
          in: path
          description: "The name of the role."
          schema:
            type: string
          style: simple
        requestBody:
          content:
            'application/json':
              schema:
                type: object
                properties:
                  force:
                    description: "Delete the role even if it is locked or assigned to accounts."
                    type: boolean
                    default: false
        responses:
          200:
            description: "Role deleted"
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    message:
                      type: string
          401:
            description: "Invalid Auth Token"
          403:
            description: "Not allowed to delete the role, or the role is locked or reserved"
          404:
            description: "Role not found"
          409:
            description: "The role is still assigned to accounts"
        """
        parameters = json_parameters(optional=True)
        force = param_get(parameters, 'force', default=False)

        try:
            delete_role(role_name, issuer=request.environ['issuer'], force=force, vo=request.environ['vo'])
        except (AccessDenied, RoleLocked, RoleReserved) as error:
            return generate_http_error_flask(403, error)
        except RoleNotFound as error:
            return generate_http_error_flask(404, error)
        except RoleInUse as error:
            return generate_http_error_flask(409, error)
        return jsonify({"message": f"Role '{role_name}' successfully deleted."}), 200


class RolePermissions(ErrorHandlingMethodView):
    def get(self, role_name: str) -> 'ResponseReturnValue':
        """
        ---
        summary: List the permissions of a role
        description: |
          List the permissions granted to a role, each with its `type` and, in the shape it is granted with, its
          target and parameters: e.g. a `did_pattern` and its `operations` for a DID permission.
        tags:
          - Role
        parameters:
        - name: role_name
          in: path
          description: "The name of the role."
          schema:
            type: string
          style: simple
        responses:
          200:
            description: "OK"
            content:
              application/json:
                schema:
                  type: array
                  items:
                    type: object
                    properties:
                      type:
                        description: "The type of the permission, e.g. `did`."
                        type: string
                      did_pattern:
                        description: "For a DID permission: the pattern of the DIDs it applies to, e.g. `data:raw*`."
                        type: string
                      operations:
                        description: "For a DID permission: the operations it grants, among `read`, `write` and `delete`."
                        type: array
                        items:
                          type: string
          401:
            description: "Invalid Auth Token"
          403:
            description: "Not allowed to list the permissions of the role"
          404:
            description: "Role not found"
        """
        try:
            permissions = list_role_permissions(role_name, issuer=request.environ['issuer'], vo=request.environ['vo'])
        except AccessDenied as error:
            return generate_http_error_flask(403, error)
        except RoleNotFound as error:
            return generate_http_error_flask(404, error)
        return jsonify(permissions), 200


class RolePermission(ErrorHandlingMethodView):
    """
    The permissions of one type of a role, e.g. `/roles/<role>/permissions/did`.

    The request body names the permission: its target and its parameters, in the shape the permissions
    are listed with, together with `force`, e.g. {"did_pattern": "data:raw*", "operations": ["read", "write"]} for a
    DID permission.

    Granting a DID permission sets exactly its `operations` on the `did_pattern`, replacing what the role had on it,
    completed with those they include: "write" includes "read", and "delete" includes "write" and "read", so
    ["write"] is stored and listed as ["read", "write"]. They may be empty (`---`): within the role, the most
    specific pattern matching a DID decides, so such a permission withdraws the DIDs it matches from a less specific
    pattern of the role. Removing a DID permission takes only the `did_pattern`, and removes nothing (404) if the
    role has no permission on it.
    """

    def post(self, role_name: str, permission_type: str) -> 'ResponseReturnValue':
        """
        ---
        summary: Grant a permission to a role
        description: |
          Grant a role a permission of a type. For a DID permission, set exactly its `operations` on the
          `did_pattern`, replacing what the role had on it: "write" includes "read", and "delete" includes
          "write" and "read". Empty operations withdraw the DIDs the pattern matches from a less specific
          pattern of the role.
        tags:
          - Role
        parameters:
        - name: role_name
          in: path
          description: "The name of the role."
          schema:
            type: string
          style: simple
        - name: permission_type
          in: path
          description: "The type of the permission, e.g. `did`."
          schema:
            type: string
          style: simple
        requestBody:
          content:
            'application/json':
              schema:
                type: object
                properties:
                  did_pattern:
                    description: "For a DID permission: `scope:name`, each side possibly ending with `*`, e.g. `data:raw*`."
                    type: string
                  operations:
                    description: "For a DID permission: the operations to grant, among `read`, `write` and `delete`; possibly empty."
                    type: array
                    items:
                      type: string
                  force:
                    description: "Grant the permission even if the role is locked."
                    type: boolean
                    default: false
        responses:
          201:
            description: "Permission granted"
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    message:
                      type: string
          400:
            description: "Invalid permission type, target or parameters"
          401:
            description: "Invalid Auth Token"
          403:
            description: "Not allowed to grant the permission, or the role is locked or reserved"
          404:
            description: "Role not found"
          409:
            description: "The same permission was granted concurrently"
        """
        parameters = json_parameters()
        force = param_get(parameters, 'force', default=False)

        try:
            add_role_permission(role=role_name, permission_type=permission_type, parameters=_permission_parameters(parameters),
                                issuer=request.environ['issuer'], force=force, vo=request.environ['vo'])
        except (AccessDenied, RoleLocked, RoleReserved) as error:
            return generate_http_error_flask(403, error)
        except InputValidationError as error:
            return generate_http_error_flask(400, error)
        except RoleNotFound as error:
            return generate_http_error_flask(404, error)
        except Duplicate as error:
            return generate_http_error_flask(409, error)
        return jsonify({"message": f"Permission of type '{permission_type}' successfully added to role '{role_name}'."}), 201

    def delete(self, role_name: str, permission_type: str) -> 'ResponseReturnValue':
        """
        ---
        summary: Revoke a permission from a role
        description: "Remove the permissions of a type from a role on a target: for a DID permission, the one on the `did_pattern`."
        tags:
          - Role
        parameters:
        - name: role_name
          in: path
          description: "The name of the role."
          schema:
            type: string
          style: simple
        - name: permission_type
          in: path
          description: "The type of the permission, e.g. `did`."
          schema:
            type: string
          style: simple
        requestBody:
          content:
            'application/json':
              schema:
                type: object
                properties:
                  did_pattern:
                    description: "For a DID permission: the pattern to remove the permission from."
                    type: string
                  force:
                    description: "Remove the permission even if the role is locked."
                    type: boolean
                    default: false
        responses:
          200:
            description: "Permission removed"
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    message:
                      type: string
                    removed:
                      description: "The number of permissions removed."
                      type: integer
          400:
            description: "Invalid permission type or target"
          401:
            description: "Invalid Auth Token"
          403:
            description: "Not allowed to remove the permission, or the role is locked or reserved"
          404:
            description: "Role not found, or the role has no such permission"
        """
        parameters = json_parameters()
        force = param_get(parameters, 'force', default=False)

        try:
            removed = delete_role_permission(role=role_name, permission_type=permission_type, parameters=_permission_parameters(parameters),
                                             issuer=request.environ['issuer'], force=force, vo=request.environ['vo'])
        except (AccessDenied, RoleLocked, RoleReserved) as error:
            return generate_http_error_flask(403, error)
        except InputValidationError as error:
            return generate_http_error_flask(400, error)
        except (RoleNotFound, RolePermissionNotFound) as error:
            return generate_http_error_flask(404, error)
        return jsonify({"message": f"{removed} permission(s) of type '{permission_type}' successfully removed from role '{role_name}'.", "removed": removed}), 200


def _permission_parameters(parameters: dict) -> dict:
    """The target and the parameters of a permission given in a request body, i.e. everything but `force`; its type validates them."""
    return {name: value for name, value in parameters.items() if name != 'force'}


class RoleAccounts(ErrorHandlingMethodView):
    def get(self, role_name: str) -> 'ResponseReturnValue':
        """
        ---
        summary: List the accounts of a role
        description: "List the accounts a role is assigned to, with the dates of each assignment."
        tags:
          - Role
        parameters:
        - name: role_name
          in: path
          description: "The name of the role."
          schema:
            type: string
          style: simple
        responses:
          200:
            description: "OK"
            content:
              application/json:
                schema:
                  type: array
                  items:
                    type: object
                    properties:
                      account:
                        description: "The account the role is assigned to."
                        type: string
                      activates_at:
                        description: "The date from which the assignment grants the role."
                        type: string
                        format: date-time
                      expires_at:
                        description: "The date at which the assignment expires, none if it does not."
                        type: string
                        format: date-time
                        nullable: true
          401:
            description: "Invalid Auth Token"
          403:
            description: "Not allowed to list the accounts of the role"
          404:
            description: "Role not found"
        """
        try:
            accounts = list_role_accounts(role_name, issuer=request.environ['issuer'], vo=request.environ['vo'])
        except AccessDenied as error:
            return generate_http_error_flask(403, error)
        except RoleNotFound as error:
            return generate_http_error_flask(404, error)
        # rendered through the API encoder, so that the dates of an assignment are
        # reported in Rucio's date format
        return Response(render_json(accounts), content_type='application/json'), 200

    def post(self, role_name: str, account: str) -> 'ResponseReturnValue':
        """
        ---
        summary: Assign a role to an account
        description: "Assign a role to an account, from now or from `activates_at`, until `expires_at` if given."
        tags:
          - Role
        parameters:
        - name: role_name
          in: path
          description: "The name of the role."
          schema:
            type: string
          style: simple
        - name: account
          in: path
          description: "The account to assign the role to."
          schema:
            type: string
          style: simple
        requestBody:
          content:
            'application/json':
              schema:
                type: object
                properties:
                  activates_at:
                    description: "The date from which the assignment grants the role. None means from now on."
                    type: string
                    format: date-time
                  expires_at:
                    description: "The date at which the assignment expires. None means that it does not expire."
                    type: string
                    format: date-time
                  force:
                    description: "Assign the role even if it is not assignable."
                    type: boolean
                    default: false
        responses:
          201:
            description: "Role assigned"
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    message:
                      type: string
          400:
            description: "Invalid dates"
          401:
            description: "Invalid Auth Token"
          403:
            description: "Not allowed to assign the role, or the role is not assignable"
          404:
            description: "Account or role not found"
          409:
            description: "The account already has the role"
        """
        parameters = json_parameters(optional=True)
        expires_at = param_get(parameters, 'expires_at', default=None)
        activates_at = param_get(parameters, 'activates_at', default=None)
        force = param_get(parameters, 'force', default=False)

        try:
            add_account_role(
                account=account,
                role=role_name,
                issuer=request.environ['issuer'],
                expires_at=expires_at,
                force=force,
                activates_at=activates_at,
                vo=request.environ['vo'],
            )
        except AccessDenied as error:
            return generate_http_error_flask(403, error)
        except InputValidationError as error:
            return generate_http_error_flask(400, error)
        except (AccountNotFound, RoleNotFound) as error:
            return generate_http_error_flask(404, error)
        except RoleAssignmentDisabled as error:
            return generate_http_error_flask(403, error)
        except Duplicate as error:
            return generate_http_error_flask(409, error)
        return jsonify({"message": f"Role '{role_name}' successfully added to account '{account}'."}), 201

    def put(self, role_name: str, account: str) -> 'ResponseReturnValue':
        """
        ---
        summary: Change the dates of a role assignment
        description: |
          Overwrite the `activates_at` and/or `expires_at` of a role assigned to an account, in one go.
          Only the dates given in the request body are changed. A null `activates_at` sets it to now,
          a null `expires_at` clears it.
        tags:
          - Role
        parameters:
        - name: role_name
          in: path
          description: "The name of the role."
          schema:
            type: string
          style: simple
        - name: account
          in: path
          description: "The account the role is assigned to."
          schema:
            type: string
          style: simple
        requestBody:
          content:
            'application/json':
              schema:
                type: object
                properties:
                  activates_at:
                    description: "The new activation date. Null sets it to now."
                    type: string
                    format: date-time
                    nullable: true
                  expires_at:
                    description: "The new expiry date. Null clears it."
                    type: string
                    format: date-time
                    nullable: true
        responses:
          200:
            description: "Dates updated"
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    message:
                      type: string
          400:
            description: "No date given, or invalid dates"
          401:
            description: "Invalid Auth Token"
          403:
            description: "Not allowed to change the dates"
          404:
            description: "The account does not have the role"
        """
        parameters = json_parameters()
        dates = {name: parameters[name] for name in ('activates_at', 'expires_at') if name in parameters}
        if not dates:
            return generate_http_error_flask(400, InputValidationError("At least one of 'activates_at' or 'expires_at' must be given."))

        try:
            stored = set_account_role_dates(account=account, role=role_name, issuer=request.environ['issuer'], vo=request.environ['vo'], **dates)
        except AccessDenied as error:
            return generate_http_error_flask(403, error)
        except InputValidationError as error:
            return generate_http_error_flask(400, error)
        except RoleAssignmentNotFound as error:
            return generate_http_error_flask(404, error)

        if 'activates_at' in dates:
            what = "Activation and expiry dates" if 'expires_at' in dates else "Activation date"
            message = f"{what} of role '{role_name}' for account '{account}' successfully updated."
        elif stored['expires_at'] is None:
            message = f"Expiry date of role '{role_name}' for account '{account}' successfully cleared."
        else:
            message = f"Expiry date of role '{role_name}' for account '{account}' successfully updated."
        return jsonify({"message": message}), 200

    def delete(self, role_name: str, account: str) -> 'ResponseReturnValue':
        """
        ---
        summary: Remove a role from an account
        description: "Remove a role from an account. A role which is not assignable is only removed with `force`."
        tags:
          - Role
        parameters:
        - name: role_name
          in: path
          description: "The name of the role."
          schema:
            type: string
          style: simple
        - name: account
          in: path
          description: "The account to remove the role from."
          schema:
            type: string
          style: simple
        requestBody:
          content:
            'application/json':
              schema:
                type: object
                properties:
                  force:
                    description: "Remove the role even if it is not assignable."
                    type: boolean
                    default: false
        responses:
          200:
            description: "Role removed"
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    message:
                      type: string
          401:
            description: "Invalid Auth Token"
          403:
            description: "Not allowed to remove the role, or the role is not assignable"
          404:
            description: "The account does not have the role"
        """
        parameters = json_parameters(optional=True)
        force = param_get(parameters, 'force', default=False)

        try:
            delete_account_role(account=account, role=role_name, issuer=request.environ['issuer'], force=force, vo=request.environ['vo'])
        except AccessDenied as error:
            return generate_http_error_flask(403, error)
        except RoleAssignmentNotFound as error:
            return generate_http_error_flask(404, error)
        except RoleAssignmentDisabled as error:
            return generate_http_error_flask(403, error)
        return jsonify({"message": f"Role '{role_name}' successfully removed from account '{account}'."}), 200


class AccountRoles(ErrorHandlingMethodView):
    def get(self, account: str) -> 'ResponseReturnValue':
        """
        ---
        summary: List the roles of an account
        description: "List the roles assigned to an account, and with `detail` the permissions they grant."
        tags:
          - Role
        parameters:
        - name: account
          in: path
          description: "The account, or `@me` for the issuer."
          schema:
            type: string
          style: simple
        - name: detail
          in: query
          description: "Also list the permissions of each role."
          schema:
            type: boolean
            default: false
        responses:
          200:
            description: "OK"
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    account:
                      description: "The account."
                      type: string
                    roles:
                      description: "The roles assigned to the account."
                      type: array
                      items:
                        type: object
                        properties:
                          role:
                            type: string
                          description:
                            type: string
                            nullable: true
                          activates_at:
                            type: string
                            format: date-time
                          expires_at:
                            type: string
                            format: date-time
                            nullable: true
                    permissions:
                      description: "With `detail`: the permissions of the roles, each with its `role`, as the permissions of a role are listed."
                      type: array
                      items:
                        type: object
          401:
            description: "Invalid Auth Token"
          403:
            description: "Not allowed to list the roles of the account"
        """
        detail = param_get_bool(request.args, 'detail', default=False)
        issuer = request.environ['issuer']
        if account == ISSUER_ACCOUNT_ALIAS:
            account = issuer
        try:
            roles = list_account_roles(account=account, issuer=issuer, detail=detail, vo=request.environ['vo'])
        except AccessDenied as error:
            return generate_http_error_flask(403, error)
        # rendered through the API encoder, so that the dates of an assignment are
        # reported in Rucio's date format
        return Response(render_json(**roles), content_type='application/json')


class ExpiredAccountRoles(ErrorHandlingMethodView):
    def delete(self) -> 'ResponseReturnValue':
        """
        ---
        summary: Clean expired account roles
        description: |
          Remove the expired role assignments of every account, whatever the role.
          With `dry_run`, only report what would be removed.
        tags:
          - Role
        requestBody:
          content:
            'application/json':
              schema:
                type: object
                properties:
                  dry_run:
                    description: "Only report what would be removed."
                    type: boolean
                    default: false
        responses:
          200:
            description: "The report of the cleaning: the expired assignments which were (or would be) removed, each with its account, role and expiry date, and a summary."
            content:
              application/json:
                schema:
                  type: object
          401:
            description: "Invalid Auth Token"
          403:
            description: "Not allowed to clean the expired role assignments."
        """
        parameters = json_parameters(optional=True)
        dry_run = param_get_bool(parameters, 'dry_run', default=False)

        try:
            report = clean_expired_account_roles(issuer=request.environ['issuer'], dry_run=dry_run, vo=request.environ['vo'])
        except AccessDenied as error:
            return generate_http_error_flask(403, error)
        # rendered through the API encoder, so that the dates are reported in Rucio's date format
        return Response(render_json(**report), content_type='application/json')


def warn_if_rbac_disabled(response: Response) -> Response:
    """Log a warning and pass it on to the client whenever a role endpoint is called while RBAC is disabled: roles can still be managed, but grant nothing."""
    if not core_role.is_rbac_enabled():
        logging.warning(RBAC_DISABLED_WARNING)
        response.headers[RBAC_WARNING_HEADER] = RBAC_DISABLED_WARNING
    return response


def blueprint() -> AuthenticatedBlueprint:
    bp = AuthenticatedBlueprint("roles", __name__, url_prefix="/roles")
    # a view per URL rule: the REST API documentation only takes one rule per view
    bp.add_url_rule("/", view_func=RoleList.as_view("role_list"), methods=[HTTPMethod.GET.value])
    bp.add_url_rule("/status", view_func=RBACStatus.as_view("rbac_status"), methods=[HTTPMethod.GET.value])
    bp.add_url_rule("/<role_name>", view_func=RoleList.as_view("role"), methods=[HTTPMethod.POST.value, HTTPMethod.PUT.value, HTTPMethod.DELETE.value])
    role_permissions_view = RolePermissions.as_view("role_permissions")
    bp.add_url_rule("/<role_name>/permissions", view_func=role_permissions_view, methods=[HTTPMethod.GET.value])
    role_permission_view = RolePermission.as_view("role_permission")
    bp.add_url_rule("/<role_name>/permissions/<permission_type>", view_func=role_permission_view, methods=[HTTPMethod.POST.value, HTTPMethod.DELETE.value])
    bp.add_url_rule("/<role_name>/accounts", view_func=RoleAccounts.as_view("role_accounts"), methods=[HTTPMethod.GET.value])
    bp.add_url_rule("/<role_name>/accounts/<account>", view_func=RoleAccounts.as_view("role_account"), methods=[HTTPMethod.POST.value, HTTPMethod.PUT.value, HTTPMethod.DELETE.value])
    # a static path, matched before `/accounts/<account>`: a GET or PUT for an account named 'expired' still reaches the account view
    bp.add_url_rule("/accounts/expired", view_func=ExpiredAccountRoles.as_view("expired_account_roles"), methods=[HTTPMethod.DELETE.value])
    account_roles_view = AccountRoles.as_view("account_roles")
    bp.add_url_rule("/accounts/<account>", view_func=account_roles_view, methods=[HTTPMethod.GET.value])
    bp.after_request(response_headers)
    bp.after_request(warn_if_rbac_disabled)
    return bp


def make_doc() -> Flask:
    doc_app = Flask(__name__)
    doc_app.register_blueprint(blueprint())
    return doc_app
