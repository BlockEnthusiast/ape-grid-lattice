from ape.exceptions import AccountsError


class GridAccountException(AccountsError):
    """
    An error that occurs in the ape Grid plugin.
    """


class GridSigningError(GridAccountException):
    """
    An error that occurs when signing a message or transaction
    using the Grid plugin.
    """


class GridDeviceError(GridAccountException):
    """
    An error that occurs when communicating with a Grid hardware device.
    """
