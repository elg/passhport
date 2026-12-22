$(document).ready(function () {
    // Dedicated SSH keys of the targets: global setting
    $(document).on( 'click', '#targetkeysswitch', function () {
        $.post('/ajax/targetkeys', {enabled: $(this).attr('data-enabled')},
               function() { window.location.reload(); })
         .fail(function(XMLHttpRequest) {
            bootbox.alert({message: $('<div>').text(
                                        XMLHttpRequest.responseText).html(),
                           className: "modal modal-danger fade in"});
         });
    });
})
